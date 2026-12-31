"""Resolving unknown sends."""
import threading

import pytest

from core_os import mbc
from core_os.db_repositories import errors as e

from .conftest import ADMIN, OPERATOR
from .flows import execute, scalar, unknown_send


@pytest.mark.parametrize("action,check,state,event", [
    ("CONFIRM", "SENT", "CONFIRMED", "DELIVERED"), ("SAFE_ABORT", "NOT_SENT", "ABORTED", None)])
def test_resolve_writes_everything_once(a, db, eac, system, action, check, state, event):
    job, key = unknown_send(db, eac)
    token = mbc.get_job(db, job).fencing_token
    system.record_provider_check(job, key, check)
    assert a.write.provider_check(job, key) == check
    one = a.write.resolve_reconciliation(job, action, key, OPERATOR, "checked")
    two = a.write.resolve_reconciliation(job, action, key, OPERATOR, "checked")
    assert (one.replayed, two.replayed) == (False, True) and one.audit == two.audit
    after = mbc.get_job(db, job)
    assert (after.state, after.fencing_token) == (state, token + 1)
    assert scalar(db, "SELECT count(*) FROM execution_ledger WHERE to_state = %s", state) == 1
    assert scalar(db, "SELECT state FROM idempotency_keys") == state
    assert scalar(db, "SELECT count(*) FROM account_events WHERE kind = 'DELIVERED'") == (1 if event else 0)
    assert a.write.find_dispatch(job)["resolution_audit"] == one.audit and a.read.reconciliation()["queue"] == []


@pytest.mark.parametrize("answers,action,why", [
    ([], "CONFIRM", "PROVIDER_CHECK_REQUIRED"), ([], "SAFE_ABORT", "PROVIDER_CHECK_REQUIRED"),
    (["UNKNOWN"], "CONFIRM", "PROVIDER_CHECK_REQUIRED"), (["NOT_SENT"], "CONFIRM", "PROVIDER_CHECK_DISAGREES"),
    (["SENT"], "SAFE_ABORT", "PROVIDER_CHECK_DISAGREES"),
    (["SENT", "NOT_SENT"], "SAFE_ABORT", "PROVIDER_CHECK_DISAGREES"),  # once seen as sent, never aborted
    (["NOT_SENT", "UNKNOWN"], "SAFE_ABORT", "PROVIDER_CHECK_REQUIRED")])
def test_operator_cannot_overrule_the_provider(a, db, eac, system, answers, action, why):
    job, key = unknown_send(db, eac)
    for answer in answers:
        system.record_provider_check(job, key, answer)
    with pytest.raises(e.ConflictError, match=why):
        a.write.resolve_reconciliation(job, action, key, ADMIN, "trust me")
    assert mbc.get_job(db, job).state == "RECONCILIATION_REQUIRED"
    assert scalar(db, "SELECT count(*) FROM admin_audit_log") == 0


def test_old_not_sent_answer_and_other_key_do_not_count(a, db, eac, system):
    job, key = unknown_send(db, eac)
    execute(db, "INSERT INTO control_provider_checks (job_id, idempotency_key, result, checked_at) "
                "VALUES (%s,%s,'NOT_SENT', now() - interval '25 hours')", job, key)
    system.record_provider_check(job, "ik_other", "SENT")
    assert a.write.provider_check(job, key) == "UNKNOWN"


def test_wrong_key_state_action_or_opposite_decision(a, db, eac, system):
    job, key = unknown_send(db, eac)
    system.record_provider_check(job, key, "SENT")
    for args, why in (((job, "CONFIRM", "ik_" + "0" * 64), "IDEMPOTENCY_KEY_MISMATCH"),
                      ((job, "RETRY", key), "ACTION_INVALID")):
        with pytest.raises(e.ConflictError, match=why):
            a.write.resolve_reconciliation(*args, ADMIN, "x")
    a.write.resolve_reconciliation(job, "CONFIRM", key, ADMIN, "ok")
    with pytest.raises(e.ConflictError, match="ALREADY_RESOLVED"):
        a.write.resolve_reconciliation(job, "SAFE_ABORT", key, ADMIN, "ok")
    execute(db, "UPDATE mbc_jobs SET state = 'UNKNOWN'")
    with pytest.raises(e.ConflictError, match="NOT_RECONCILABLE"):
        a.write.resolve_reconciliation(job, "CONFIRM", key, ADMIN, "ok")


def test_stale_update_changes_nothing(a, db, eac, system, monkeypatch):
    """The job moved on although the row was read as open: the guarded UPDATE matches no row."""
    from core_os.db_repositories import reconciliation_write as rw
    job, key = unknown_send(db, eac)
    system.record_provider_check(job, key, "SENT")
    real = rw.find_dispatch
    monkeypatch.setattr(rw, "find_dispatch", lambda *x, **k: {**real(*x, **k), "fencing_token": 0})
    with pytest.raises(e.ConflictError, match="STALE_RESOLUTION"):
        a.write.resolve_reconciliation(job, "CONFIRM", key, ADMIN, "ok")
    assert mbc.get_job(db, job).state == "RECONCILIATION_REQUIRED"


def test_parallel_resolves_write_once(a, db, eac, system):
    job, key = unknown_send(db, eac)
    system.record_provider_check(job, key, "SENT")
    results, start = [], threading.Barrier(6)

    def go():
        start.wait()
        results.append(a.write.resolve_reconciliation(job, "CONFIRM", key, OPERATOR, "same").replayed)
    threads = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == [False] + [True] * 5
    assert scalar(db, "SELECT count(*) FROM execution_ledger WHERE to_state = 'CONFIRMED'") == 1


def test_inbound_resolution_has_no_operator_audit(a, db, eac):
    job, key = unknown_send(db, eac)
    execute(db, "UPDATE mbc_jobs SET state = 'CONFIRMED'")
    assert a.write.find_dispatch(job)["resolution_audit"] is None
    assert a.write.resolve_reconciliation(job, "CONFIRM", key, ADMIN, "late").audit is None
    with pytest.raises(e.NotFoundError):
        a.write.find_dispatch("job-404")
