"""CORE-008: the four mandatory PR #1 proof suites (deterministic, real Postgres).

1. Stale-worker fencing chaos        -> StaleWorkerError, 0 double dispatches
2. TOCTOU opt-out concurrency race   -> DENY/HOLD at T-1s, 0 messages sent
3. Mid-dispatch crash injection      -> UNKNOWN -> RECONCILIATION_REQUIRED, 0 blind retries,
                                        provider sent check resolves CONFIRMED / ABORTED
4. Fail-closed EAC / Neon outage     -> HOLD, 0 outbound actions
"""
import threading
from datetime import datetime, timezone

import pytest

from core_os import mbc, outbox, upe
from core_os.db import Database
from core_os.errors import BlindRetryRefused, StaleWorkerError
from core_os.inbound import InboundProcessor, sign

from .helpers import BRANCH_POLICY, TODAY, RecordingProvider, expire_lease, make_job

KEY = b"s" * 32


def gate(db, eac):
    return upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)


def opt_out(db, eac, contact_hmac, event_id, flush=True):
    e = {"event_id": event_id, "type": "opt_out", "source": "mail_provider",
         "payload": {"contact_hmac": contact_hmac}, "event_ts": datetime.now(timezone.utc).isoformat()}
    e["signature"] = sign(e, KEY)
    return InboundProcessor(db, KEY, eac=eac).process(e, flush=flush)


def sends(db):
    with db.session() as conn:
        return conn.execute("SELECT count(*) AS n FROM idempotency_keys").fetchone()["n"]


# ---------------- Suite 1: stale-worker fencing ----------------
class TestStaleWorkerFencing:
    def test_worker_a_wakes_after_takeover(self, db, eac):
        g = gate(db, eac)
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "worker-A", 1, used_cu_hours=0)
        permit_a = g.authorize(a).permit
        expire_lease(db, "job-1")                                    # A stalls, lease lapses
        [b] = mbc.claim_batch(db, "worker-B", 1, used_cu_hours=0)    # B takes over
        assert b.fencing_token == a.fencing_token + 1
        provider = RecordingProvider()
        d_b = g.authorize(b)
        assert g.dispatch(b, d_b.permit, provider).status == "ACCEPTED"
        with pytest.raises(StaleWorkerError):                        # A wakes up
            g.dispatch(a, permit_a, provider)
        with pytest.raises(StaleWorkerError):
            with db.session() as conn:
                mbc.fenced_set_state(conn, a.job_id, a.fencing_token, "DISPATCHING", ("AUTHORIZED", "ACCEPTED"),
                                     require_live_lease=False)
        assert len(provider.sent) == 1 and provider.sent[0][0] == "job-1" and sends(db) == 1

    def test_stale_permit_rejected_by_eac_fence(self, db, eac):
        g = gate(db, eac)
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "worker-A", 1, used_cu_hours=0)
        g.authorize(a)
        expire_lease(db, "job-1")
        [b] = mbc.claim_batch(db, "worker-B", 1, used_cu_hours=0)
        g.authorize(b)
        req = {"job_id": "job-1", "prospect_key": a.prospect_key, "contact_hmac": a.contact_hmac,
               "fencing_token": a.fencing_token, "suppression_version": 0}
        assert eac.revalidate(req) == {"verdict": "DENY", "reason": "STALE_FENCE"}

    def test_reaped_dispatcher_cannot_record_late_result(self, db, eac):
        g = gate(db, eac)
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "worker-A", 1, used_cu_hours=0)
        d = g.authorize(a)

        def stall_then_get_reaped(job):
            expire_lease(db, job.job_id)
            assert mbc.reap_expired_dispatches(db) == [job.job_id]

        provider = RecordingProvider(before_send=stall_then_get_reaped)
        with pytest.raises(StaleWorkerError):
            g.dispatch(a, d.permit, provider)        # send happened, ACCEPTED write is fenced out
        job = mbc.get_job(db, "job-1")
        assert job.state == "RECONCILIATION_REQUIRED" and len(provider.sent) == 1
        assert mbc.claim_batch(db, "worker-B", 5, used_cu_hours=0) == []
        with pytest.raises(BlindRetryRefused):
            upe.retry(db, "job-1")

    def test_parallel_takeover_storm_single_dispatch(self, db, eac):
        g = gate(db, eac)
        make_job(db, 1)
        provider = RecordingProvider()
        holders = []
        for i in range(6):                           # 6 successive takeovers of one job
            if holders:
                expire_lease(db, "job-1")
            [got] = mbc.claim_batch(db, f"w{i}", 1, used_cu_hours=0)
            holders.append((got, g.authorize(got).permit))
        results, barrier, lock = [], threading.Barrier(len(holders)), threading.Lock()

        def run(job, permit):
            barrier.wait()
            try:
                r = g.dispatch(job, permit, provider).status
            except StaleWorkerError:
                r = "STALE"
            with lock:
                results.append(r)

        ts = [threading.Thread(target=run, args=h) for h in holders]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert len(holders) == 6
        assert sorted(results) == ["ACCEPTED"] + ["STALE"] * 5   # only the newest token dispatches
        assert len(provider.sent) == 1 and sends(db) == 1


# ---------------- Suite 2: TOCTOU opt-out race ----------------
class _OptOutBeforeRevalidate:
    """EAC wrapper: the prospect opts out milliseconds before the T-1s check."""

    def __init__(self, db, inner, contact):
        self.db, self.inner, self.contact = db, inner, contact

    def sync(self, payload):
        self.inner.sync(payload)

    def revalidate(self, req):
        opt_out(self.db, self.inner, self.contact, "race-1")   # bump + push to EAC
        return self.inner.revalidate(req)


class _OptOutAfterRevalidate(_OptOutBeforeRevalidate):
    """Opt-out commits in Neon after EAC said ALLOW but before the final gate."""

    def revalidate(self, req):
        ans = self.inner.revalidate(req)
        opt_out(self.db, None, self.contact, "race-2", flush=False)
        return ans


class TestTOCTOUOptOut:
    def test_opt_out_just_before_t1_is_denied_by_eac(self, db, eac):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        d = gate(db, eac).authorize(a)
        racing = upe.UPE(db, _OptOutBeforeRevalidate(db, eac, a.contact_hmac), branch_policy=BRANCH_POLICY,
                         today=lambda: TODAY)
        provider = RecordingProvider()
        r = racing.dispatch(a, d.permit, provider)
        assert (r.status, r.reason) == ("DENY", "EAC:SUPPRESSED")
        assert provider.sent == [] and sends(db) == 0 and eac.state.suppression_version == 1

    def test_opt_out_between_eac_and_final_gate_is_held(self, db, eac):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        d = gate(db, eac).authorize(a)
        racing = upe.UPE(db, _OptOutAfterRevalidate(db, eac, a.contact_hmac), branch_policy=BRANCH_POLICY,
                         today=lambda: TODAY)
        provider = RecordingProvider()
        r = racing.dispatch(a, d.permit, provider)
        assert (r.status, r.reason) == ("HOLD", "SUPPRESSION_VERSION_CHANGED")
        assert provider.sent == [] and sends(db) == 0

    def test_opt_out_before_precheck_denied(self, db, eac):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        g = gate(db, eac)
        d = g.authorize(a)
        opt_out(db, eac, a.contact_hmac, "early")
        provider = RecordingProvider()
        assert g.dispatch(a, d.permit, provider).status == "DENY" and provider.sent == []

    def test_unrelated_opt_out_bumps_version_and_holds_safely(self, db, eac):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        g = gate(db, eac)
        d = g.authorize(a)
        opt_out(db, eac, "someone-else", "other")
        provider = RecordingProvider()
        r = g.dispatch(a, d.permit, provider)
        assert (r.status, r.reason) == ("HOLD", "SUPPRESSION_VERSION_CHANGED") and provider.sent == []
        assert upe.retry(db, "job-1") is True                       # re-authorize later with fresh version
        [a2] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        d2 = g.authorize(a2)
        assert g.dispatch(a2, d2.permit, provider).status == "ACCEPTED" and len(provider.sent) == 1


# ---------------- Suite 3: crash injection + reconciliation ----------------
class ProcessCrash(BaseException):
    """Not an Exception: simulates the worker process dying mid-dispatch."""


class TestCrashReconciliation:
    def _authorized(self, db, eac, n=1):
        make_job(db, n)
        [a] = [j for j in mbc.claim_batch(db, "A", 5, used_cu_hours=0) if j.job_id == f"job-{n}"]
        return a, gate(db, eac).authorize(a)

    def test_network_timeout_goes_unknown_then_reconciliation(self, db, eac):
        a, d = self._authorized(db, eac)
        r = gate(db, eac).dispatch(a, d.permit, RecordingProvider(fail=TimeoutError("provider timeout")))
        assert (r.status, r.reason) == ("RECONCILIATION_REQUIRED", "UNKNOWN:TimeoutError")
        with db.session() as conn:
            tail = [(x["from_state"], x["to_state"]) for x in conn.execute(
                "SELECT from_state, to_state FROM execution_ledger WHERE job_id='job-1' ORDER BY entry_id")][-2:]
        assert tail == [("DISPATCHING", "UNKNOWN"), ("UNKNOWN", "RECONCILIATION_REQUIRED")]
        with pytest.raises(BlindRetryRefused):
            upe.retry(db, "job-1")
        assert mbc.claim_batch(db, "B", 5, used_cu_hours=0) == []

    def test_hard_crash_reaped_then_provider_says_sent(self, db, eac):
        a, d = self._authorized(db, eac)
        provider = RecordingProvider()

        def crash_after_send(job):
            provider.sent.append((job.job_id, "crashed-mid-flight"))
            raise ProcessCrash()

        provider.before_send = crash_after_send
        with pytest.raises(ProcessCrash):
            gate(db, eac).dispatch(a, d.permit, provider)
        assert mbc.get_job(db, "job-1").state == "DISPATCHING"
        expire_lease(db, "job-1")
        assert mbc.reap_expired_dispatches(db) == ["job-1"]
        assert mbc.get_job(db, "job-1").state == "RECONCILIATION_REQUIRED"
        with pytest.raises(BlindRetryRefused):
            upe.retry(db, "job-1")
        assert mbc.claim_batch(db, "B", 5, used_cu_hours=0) == []
        e = {"event_id": "chk-1", "type": "provider_sent", "source": "provider_sent_check",
             "payload": {"job_id": "job-1", "provider_msg_id": "prov-77"},
             "event_ts": datetime.now(timezone.utc).isoformat()}
        e["signature"] = sign(e, KEY)
        assert InboundProcessor(db, KEY, eac=eac).process(e).action == "confirmed"
        assert mbc.get_job(db, "job-1").state == "CONFIRMED" and len(provider.sent) == 1 and sends(db) == 1
        with db.session() as conn:
            ik = conn.execute("SELECT state, provider_msg_id FROM idempotency_keys").fetchone()
        assert ik == {"state": "CONFIRMED", "provider_msg_id": "prov-77"}

    def test_provider_says_not_sent_aborts_safely(self, db, eac):
        a, d = self._authorized(db, eac)
        gate(db, eac).dispatch(a, d.permit, RecordingProvider(fail=ConnectionResetError()))
        e = {"event_id": "chk-2", "type": "provider_not_sent", "source": "provider_sent_check",
             "payload": {"job_id": "job-1"}, "event_ts": datetime.now(timezone.utc).isoformat()}
        e["signature"] = sign(e, KEY)
        assert InboundProcessor(db, KEY, eac=eac).process(e).action == "aborted"
        assert mbc.get_job(db, "job-1").state == "ABORTED"
        with pytest.raises(BlindRetryRefused):
            upe.retry(db, "job-1")
        assert sends(db) == 1  # the single key stays; no second attempt exists


# ---------------- Suite 4: fail-closed EAC / Neon outage ----------------
class TestFailClosedOutage:
    @pytest.mark.parametrize("fault,reason", [("unreachable", "EAC_UNAVAILABLE"), ("error500", "EAC_UNAVAILABLE"),
                                              ("garbage", "EAC:EAC_MALFORMED")])
    def test_eac_faults_hold(self, db, eac, fault, reason):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        g = gate(db, eac)
        d = g.authorize(a)
        eac.fault = fault
        provider = RecordingProvider()
        r = g.dispatch(a, d.permit, provider)
        assert (r.status, r.reason) == ("HOLD", reason) and provider.sent == [] and sends(db) == 0
        assert mbc.get_job(db, "job-1").state == "HELD"

    def test_stale_watermark_holds(self, db, eac, clock):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        g = gate(db, eac)
        d = g.authorize(a)
        clock.offset = 121_000 + outbox.COMMIT_SAFETY_MS   # sync loop silent for > max lag
        provider = RecordingProvider()
        r = g.dispatch(a, d.permit, provider)
        assert (r.status, r.reason) == ("HOLD", "EAC:STALE_WATERMARK") and provider.sent == []

    def test_never_synced_eac_holds(self, db, clock):
        from core_os.eac import InMemoryEAC
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        down = InMemoryEAC(clock_ms=clock)
        down.fault = "unreachable"
        g = gate(db, down)
        d = g.authorize(a)                 # lock never reached EAC
        down.fault = None
        provider = RecordingProvider()
        r = g.dispatch(a, d.permit, provider)
        assert (r.status, r.reason) == ("HOLD", "EAC:NO_WATERMARK") and provider.sent == []

    def test_kill_switch_denies(self, db, eac):
        make_job(db, 1)
        [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
        g = gate(db, eac)
        d = g.authorize(a)
        outbox.set_kill_switch(db, True)
        outbox.run_once(db, eac)
        provider = RecordingProvider()
        assert g.dispatch(a, d.permit, provider).reason == "EAC:KILL_SWITCH" and provider.sent == []

    def test_neon_outage_holds_with_zero_actions(self, eac):
        dead = Database("host=127.0.0.1 port=1 user=nobody dbname=none", connect_timeout=1)
        g = upe.UPE(dead, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)
        job = mbc.Job("j", "mail-b1", "a", "p", "h", "US", "mail", "mail", "send", "CLAIMED", 1, None, "w", {})
        provider = RecordingProvider()
        assert g.authorize(job).verdict == "HOLD"
        assert g.dispatch(job, upe.Permit("x", "j", 1, 0, "mail", "p", "h", None), provider).status == "HOLD"
        assert provider.sent == [] and eac.revalidate_calls == 0
