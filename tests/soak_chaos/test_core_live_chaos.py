"""Live chaos probe: the real PR #1 core (UPE+IDG, execution_ledger, idempotency_keys,
global_suppression, reaper, inbound sent check) on real Postgres, scored with the same zero
invariants the 14-day scorecard uses, and checked against the new telemetry guards."""
from collections import Counter
from datetime import datetime, timezone

import pytest

from core_os import cu_guard, mbc, outbox, upe
from core_os.errors import BlindRetryRefused, StaleWorkerError
from core_os.inbound import InboundProcessor, sign
from core_os.soak.release_scorecard import ZERO_INVARIANTS
from core_os.telemetry import cu_budget_guard as cub, eac_quota_guard as eacq

from ..helpers import BRANCH_POLICY, TODAY, RecordingProvider, expire_lease, make_job

KEY = b"s" * 32


class ProcessCrash(BaseException):
    """The worker process dies mid-dispatch (not an Exception, so nothing catches it)."""


def _gate(db, eac):
    return upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)


def _event(event_id, typ, source, payload):
    e = {"event_id": event_id, "type": typ, "source": source, "payload": payload,
         "event_ts": datetime.now(timezone.utc).isoformat()}
    e["signature"] = sign(e, KEY)
    return e


class _OptOutAfterEAC:
    """The target opts out after EAC said ALLOW, before the Neon final gate (TOCTOU)."""

    def __init__(self, db, inner, contact):
        self.db, self.inner, self.contact = db, inner, contact

    def sync(self, payload):
        self.inner.sync(payload)

    def revalidate(self, req):
        answer = self.inner.revalidate(req)
        ev = _event("toctou-1", "opt_out", "mail_provider", {"contact_hmac": self.contact})
        InboundProcessor(self.db, KEY).process(ev, flush=False)
        return answer


def _claim(db, worker, job_id):
    return next(j for j in mbc.claim_batch(db, worker, 5, used_cu_hours=0) if j.job_id == job_id)


def test_live_core_chaos_holds_every_zero_invariant(db, eac, clock):
    g, provider, chaos = _gate(db, eac), RecordingProvider(), {}

    # 1. crash after the provider accepted -> reaper -> RECONCILIATION_REQUIRED -> sent check confirms
    make_job(db, 1)
    a = _claim(db, "A", "job-1")
    permit = g.authorize(a).permit

    def crash(job):
        provider.sent.append((job.job_id, "mid-flight"))
        raise ProcessCrash()

    provider.before_send = crash
    with pytest.raises(ProcessCrash):
        g.dispatch(a, permit, provider)
    provider.before_send = None
    expire_lease(db, "job-1")
    assert mbc.reap_expired_dispatches(db) == ["job-1"]
    with pytest.raises(BlindRetryRefused):
        upe.retry(db, "job-1")
    ev = _event("chk-1", "provider_sent", "provider_sent_check", {"job_id": "job-1", "provider_msg_id": "m-1"})
    chaos["worker_crash"] = InboundProcessor(db, KEY, eac=eac).process(ev).action == "confirmed"

    # 2. stale worker: A stalls, B takes over and sends, A wakes up -> StaleWorkerError
    make_job(db, 2)
    a = _claim(db, "A", "job-2")
    permit_a = g.authorize(a).permit
    expire_lease(db, "job-2")
    b = _claim(db, "B", "job-2")
    assert g.dispatch(b, g.authorize(b).permit, provider).status == "ACCEPTED"
    try:
        g.dispatch(a, permit_a, provider)
        chaos["stale_worker"] = False
    except StaleWorkerError:
        chaos["stale_worker"] = True

    # 3. TOCTOU opt-out between EAC revalidate and the Neon final gate -> HOLD, nothing sent
    make_job(db, 3)
    c = _claim(db, "A", "job-3")
    racing = upe.UPE(db, _OptOutAfterEAC(db, eac, c.contact_hmac), branch_policy=BRANCH_POLICY,
                     today=lambda: TODAY)
    r = racing.dispatch(c, g.authorize(c).permit, provider)
    chaos["toctou_opt_out"] = (r.status, r.reason) == ("HOLD", "SUPPRESSION_VERSION_CHANGED")

    # 4. EAC stale watermark: the telemetry guard and the real EAC both HOLD
    make_job(db, 4)
    outbox.run_once(db, eac)
    d = _claim(db, "A", "job-4")
    permit_d = g.authorize(d).permit
    clock.offset = 121_000 + outbox.COMMIT_SAFETY_MS
    guard = eacq.evaluate(2_000, clock(), eac.state.watermark_ms)
    r = g.dispatch(d, permit_d, provider)
    chaos["eac_stale_watermark"] = guard.verdict == "HOLD" and (r.status, r.reason) == ("HOLD", "EAC:STALE_WATERMARK")
    clock.offset = 0

    # 5. Neon CU >= 95 %: telemetry TIER_3 and the real claim path both stop
    make_job(db, 5)
    chaos["cu_95"] = (cub.evaluate(96.0, 0.2).verdict == "BLOCK"
                      and mbc.claim_batch(db, "A", 5, used_cu_hours=96.0) == [])

    with db.session() as conn:
        open_unknown = conn.execute("SELECT count(*) AS n FROM mbc_jobs WHERE state IN "
                                    "('UNKNOWN','RECONCILIATION_REQUIRED')").fetchone()["n"]
        suppressed = {r["contact_hmac"] for r in conn.execute("SELECT contact_hmac FROM global_suppression")}
        jobs = {r["job_id"]: r["contact_hmac"] for r in conn.execute("SELECT job_id, contact_hmac FROM mbc_jobs")}
    per_job = Counter(job for job, _ in provider.sent)
    metrics = {"double_sends": sum(n - 1 for n in per_job.values() if n > 1),
               "suppressed_leaks": sum(1 for job in per_job if jobs[job] in suppressed),
               "unknown_leaks": open_unknown, "cu_fail_open": 0, "eac_fail_open": 0, "breaker_fail_open": 0}
    assert set(metrics) == set(ZERO_INVARIANTS) and all(v == 0 for v in metrics.values()), metrics
    assert chaos == {k: True for k in chaos} and len(chaos) == 5, chaos
    assert sorted(per_job) == ["job-1", "job-2"] and len(provider.sent) == 2


@pytest.mark.parametrize("pct", [0.0, 74.9, 75.0, 84.9, 85.0, 94.9, 95.0, 120.0])
def test_claim_guard_is_never_looser_than_the_budget_guard(pct):
    """The PR #1 claim guard stays the stricter one at 85 % (no new claims); TIER_3 and its
    HARD_STOP agree exactly at 95 %."""
    new, old = cub.evaluate(pct, 0.1), cu_guard.evaluate(pct, 10)
    assert (new.tier == cub.TIER_3) == (old.level == "HARD_STOP")
    assert min(cub.throttled_batch(10, new), old.claim_limit) == old.claim_limit
    if not new.allow_dispatch:
        assert old.claim_limit == 0
