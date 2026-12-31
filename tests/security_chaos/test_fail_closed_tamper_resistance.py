"""Tampered safety files, missing config, replays, and isolation between branches and accounts.

core_os on main has no tenant_id. Its isolation boundary is branch + account, which is what is tested here.
contracts.tenants_are_isolated() is ready for the branches that do carry tenants. Global suppression is
shared on purpose: an opt-out must stop every branch.
"""
from __future__ import annotations

import json
import math
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core_os import cu_guard, inbound, mbc, outbox, safety_guard, secret_broker, upe
from core_os.errors import (BlindRetryRefused, CoreOSError, DuplicateDispatchError, InboundRejected, SecretBrokerError,
                            StaleWorkerError)

from ..helpers import BRANCH_POLICY, TODAY, RecordingProvider, make_job
from . import contracts

KEY = b"k" * 32
GOOD_LOCK = safety_guard.LOCK_FILE.read_text(encoding="utf-8")
REAL_LOCK_ERROR = safety_guard.lock_error


def gate(db, eac, policy=BRANCH_POLICY) -> upe.UPE:
    return upe.UPE(db, eac, branch_policy=policy, today=lambda: TODAY)


def claimed(db, worker="w") -> mbc.Job:
    [job] = mbc.claim_batch(db, worker, 1, used_cu_hours=0)
    return job


def event(etype, source, eid, *, at=None, **payload) -> dict:
    e = {"event_id": eid, "type": etype, "source": source, "payload": payload,
         "event_ts": (at or datetime.now(timezone.utc)).isoformat()}
    return {**e, "signature": inbound.sign(e, KEY)}


def one_file_changed() -> str:
    data = json.loads(GOOD_LOCK)
    data["sha256"]["core_os/upe.py"] = "0" * 64
    return json.dumps(data)


def one_file_missing() -> str:
    data = json.loads(GOOD_LOCK)
    del data["sha256"]["core_os/shield.py"]
    return json.dumps(data)


BAD_LOCKS = {"missing": None, "empty": "", "truncated": GOOD_LOCK[: len(GOOD_LOCK) // 2], "not json": "sha256: ok",
             "wrong type": "[]", "null": '{"sha256": null}', "no hashes": '{"sha256": {}}', "no key": "{}",
             "one changed": one_file_changed(), "one missing": one_file_missing()}


@pytest.fixture()
def tamper(monkeypatch, tmp_path):
    def apply(content: str | None) -> None:
        path = tmp_path / "lock.json"
        if content is not None:
            path.write_text(content, encoding="utf-8")
        monkeypatch.setattr(safety_guard, "lock_error", lambda: REAL_LOCK_ERROR(lock_file=path))
    return apply


# ---------------- safety lock ----------------
def test_untouched_lock_passes(tamper):
    tamper(GOOD_LOCK)
    assert safety_guard.lock_error() is None


@pytest.mark.parametrize("name", BAD_LOCKS)
def test_bad_lock_blocks_at_authorize(db, eac, tamper, name):
    make_job(db, 1)
    tamper(BAD_LOCKS[name])
    d = gate(db, eac).authorize(claimed(db))
    assert d.verdict == "HOLD" and d.rule.startswith("SHIELD:SH-26:SAFETY_LOCK_") and d.permit is None


@pytest.mark.parametrize("name", ["missing", "one changed"])
def test_lock_broken_after_authorize_still_sends_nothing(db, eac, tamper, name):
    make_job(db, 1)
    job, provider = claimed(db), RecordingProvider()
    d = gate(db, eac).authorize(job)
    assert d.verdict == "ALLOW"
    tamper(BAD_LOCKS[name])
    r = gate(db, eac).dispatch(job, d.permit, provider)
    assert r.status == "HOLD" and provider.sent == [] and mbc.get_job(db, "job-1").state == "HELD"


def test_limits_cannot_be_raised_at_run_time():
    for change in (lambda: safety_guard.CEILINGS.__setitem__("mail_daily", 10**6),
                   lambda: safety_guard.LAYERS.pop("SH-26"),
                   lambda: setattr(safety_guard.LAYERS["SH-01"], "status", "PROTECTIVE")):
        with pytest.raises((TypeError, AttributeError)):
            change()


# ---------------- missing or broken configuration ----------------
@pytest.mark.parametrize("usage", [None, -1, math.nan, math.inf, 95.0, 1e9])
def test_unknown_compute_usage_claims_nothing(db, usage):
    make_job(db, 1)
    assert mbc.claim_batch(db, "w", 10, used_cu_hours=usage) == []
    assert cu_guard.evaluate(usage, 10).level == "HARD_STOP"


@pytest.mark.parametrize("policy", [{}, {"mail-b1": set()}, {"other": {"send"}}])
def test_missing_branch_policy_denies(db, eac, policy):
    make_job(db, 1)
    assert gate(db, eac, policy).authorize(claimed(db)).rule == "BRANCH_UNAUTHORIZED"


@pytest.mark.parametrize("env", [{}, {"ROOT_MASTER_KEY_V1": ""}, {"ROOT_MASTER_KEY_V1": "AAAA"}, {"ROOT_MASTER_KEY": "x"}])
def test_missing_or_short_keys_stop_the_broker(env):
    with pytest.raises(SecretBrokerError):
        secret_broker.KeyRing.from_env(env)


def test_short_inbound_key_is_refused(db):
    with pytest.raises(ValueError):
        inbound.InboundProcessor(db, b"short")


# ---------------- replays ----------------
@pytest.mark.parametrize("state", ["ACCEPTED", "CONFIRMED", "ABORTED"])
def test_idempotency_key_never_expires(db, eac, state):
    """A sent job is forced back to QUEUED and its key is made 400 days old: still no second send."""
    make_job(db, 1)
    job, provider, g = claimed(db), RecordingProvider(), gate(db, eac)
    assert g.dispatch(job, g.authorize(job).permit, provider).status == "ACCEPTED"
    with db.session() as conn:
        conn.execute("UPDATE idempotency_keys SET state = %s, created_at = now() - interval '400 days', "
                     "updated_at = now() - interval '400 days'", (state,))
        conn.execute("UPDATE mbc_jobs SET state = 'QUEUED', lease_expires_at = NULL")
    outbox.run_once(db, eac)  # the unlock of the first send is synced, so EAC does not hold for another reason
    again = claimed(db, "w2")
    d = g.authorize(again)
    assert d.verdict == "ALLOW"  # the key is what stops it, at the last gate
    with pytest.raises(DuplicateDispatchError):
        g.dispatch(again, d.permit, provider)
    assert len(provider.sent) == 1
    with pytest.raises(BlindRetryRefused):
        upe.retry(db, "job-1")


def test_permit_is_bound_to_job_and_fence_and_a_used_one_is_dead(db, eac):
    make_job(db, 1)
    make_job(db, 2, account="acct-2")
    a, b = mbc.claim_batch(db, "w", 2, used_cu_hours=0)
    g, provider = gate(db, eac), RecordingProvider()
    pa = g.authorize(a).permit
    g.authorize(b)
    for bad in (pa, replace(pa, job_id="job-2", fencing_token=99)):
        with pytest.raises(StaleWorkerError):
            g.dispatch(b, bad, provider)
    assert g.dispatch(a, pa, provider).status == "ACCEPTED"
    try:
        assert g.dispatch(a, pa, provider).status in ("HOLD", "DENY")
    except CoreOSError:
        pass
    assert len(provider.sent) == 1


def test_made_up_permit_sends_nothing(db, eac):
    make_job(db, 1)
    job, provider = claimed(db), RecordingProvider()
    forged = upe.Permit("forged", job.job_id, job.fencing_token, 0, "mail", job.prospect_key, job.contact_hmac,
                        datetime.now(timezone.utc) + timedelta(days=365))
    try:
        assert gate(db, eac).dispatch(job, forged, provider).status in ("HOLD", "DENY")
    except CoreOSError:
        pass
    assert provider.sent == []


def test_replayed_and_outdated_events_change_nothing(db, eac):
    make_job(db, 1)
    job, g, p = claimed(db), gate(db, eac), inbound.InboundProcessor(db, KEY, eac=eac)
    g.dispatch(job, g.authorize(job).permit, RecordingProvider(fail=TimeoutError()))
    sent = event("provider_sent", "provider_sent_check", "c-1", job_id="job-1")
    assert p.process(sent).action == "confirmed"
    assert p.process(sent).status == "DUPLICATE"
    late = event("provider_not_sent", "provider_sent_check", "c-2", job_id="job-1")
    assert p.process(late).action == "ignored_in_confirmed" and mbc.get_job(db, "job-1").state == "CONFIRMED"
    now = datetime.now(timezone.utc)
    for eid, at in (("old", now - timedelta(days=8)), ("future", now + timedelta(hours=1))):
        with pytest.raises(InboundRejected, match="window"):
            p.process(event("opt_out", "operator", eid, at=at, contact_hmac="h"))


# ---------------- isolation ----------------
def test_branch_a_cannot_use_an_account_of_branch_b(db, eac):
    policy = {"branch-a": {"send"}, "branch-b": {"send"}}
    make_job(db, 1, branch="branch-b", account="acct-b")
    make_job(db, 2, branch="branch-a", account="acct-b")  # A's job names B's account
    jobs = {j.job_id: j for j in mbc.claim_batch(db, "w", 2, used_cu_hours=0)}
    g = gate(db, eac, policy)
    d = g.authorize(jobs["job-2"])
    assert (d.verdict, d.rule) == ("DENY", "ACCOUNT_NOT_OWNED")
    assert g.authorize(jobs["job-1"]).verdict == "ALLOW"


def test_a_sent_check_settles_only_its_own_job(db, eac):
    policy = {"branch-a": {"send"}, "branch-b": {"send"}}
    for n, name in ((1, "a"), (2, "b")):
        make_job(db, n, branch=f"branch-{name}", account=f"acct-{name}")
    g = gate(db, eac, policy)
    for job in mbc.claim_batch(db, "w", 2, used_cu_hours=0):
        g.dispatch(job, g.authorize(job).permit, RecordingProvider(fail=TimeoutError()))
    inbound.InboundProcessor(db, KEY).process(event("provider_not_sent", "provider_sent_check", "c", job_id="job-1"))
    assert [mbc.get_job(db, f"job-{n}").state for n in (1, 2)] == ["ABORTED", "RECONCILIATION_REQUIRED"]


def test_secrets_open_only_in_their_own_branch_and_account():
    ring = secret_broker.KeyRing({1: b"r" * 32})
    env = secret_broker.encrypt(ring, "branch-b", "acct-1", b"value")
    for branch, account in (("branch-a", "acct-1"), ("branch-b", "acct-2"), ("branch-b|acct-1", ""), ("branch", "b|acct-1")):
        with pytest.raises(SecretBrokerError):
            secret_broker.decrypt(ring, branch, account, env)
    assert secret_broker.decrypt(ring, "branch-b", "acct-1", env) == b"value"


def test_an_opt_out_stops_every_branch(db, eac):
    """Shared on purpose: a person who opted out of one branch must not hear from another."""
    policy = {"branch-a": {"send"}, "branch-b": {"send"}}
    make_job(db, 1, branch="branch-a", account="acct-a")
    make_job(db, 2, branch="branch-b", account="acct-b")
    with db.session() as conn:
        conn.execute("UPDATE mbc_jobs SET contact_hmac = 'same-person'")
    inbound.InboundProcessor(db, KEY, eac=eac).process(event("opt_out", "mail_provider", "o", contact_hmac="same-person"))
    rules = [gate(db, eac, policy).authorize(j).rule for j in mbc.claim_batch(db, "w", 2, used_cu_hours=0)]
    assert rules == ["SUPPRESSED", "SUPPRESSED"]


# ---------------- known gap ----------------
def test_gap_changed_payload_gets_a_new_idempotency_key(db, eac):
    """Needs direct database access: a sent job forced to QUEUED with another payload is sent again, because the
    key covers the payload and idempotency_keys has no unique job_id. No code path in core_os does this."""
    make_job(db, 1)
    job, provider, g = claimed(db), RecordingProvider(), gate(db, eac)
    g.dispatch(job, g.authorize(job).permit, provider)
    with db.session() as conn:
        conn.execute("UPDATE mbc_jobs SET state = 'QUEUED', lease_expires_at = NULL, "
                     "payload_json = payload_json || '{\"template\": \"t2\"}'")
    outbox.run_once(db, eac)
    again = claimed(db, "w2")
    with contracts.known_gap("one job_id can hold only one idempotency key"):
        try:
            g.dispatch(again, g.authorize(again).permit, provider)
        except CoreOSError:
            pass
        assert len(provider.sent) == 1, "the same job was sent twice"
