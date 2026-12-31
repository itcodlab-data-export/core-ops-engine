"""Approval tickets."""
import pytest

from core_os import mbc
from core_os.db_repositories import errors as e
from core_os.errors import StaleWorkerError
from tests import helpers as h

from .conftest import ADMIN, OPERATOR
from .flows import execute, job_for, scalar, unknown_send, upe


@pytest.fixture()
def ticket(system):
    return system.open_ticket("tenant-a", "TWO_FACTOR_OWNER_VERIFY", "acct-1", "act-1")


def token_for(a, ticket):
    return a.write.record_approval_action(ticket, "REQUEST_TOKEN", OPERATOR, "review").data["review_token"]


def test_token_then_approve_and_replay(a, db, ticket):
    token = token_for(a, ticket)
    assert token not in str(scalar(db, "SELECT row_to_json(t)::text FROM control_approval_tickets t"))
    one = a.write.record_approval_action(ticket, "APPROVE", OPERATOR, "fine", review_token=token)
    two = a.write.record_approval_action(ticket, "APPROVE", OPERATOR, "fine", review_token=token)
    assert one.data["state"] == "APPROVED" and two.replayed and one.audit == two.audit
    assert a.read.approvals()[0]["reviewer"] == "control:operator"
    for action in ("REQUEST_TOKEN", "ABORT_RELEASE_LOCKS"):
        with pytest.raises(e.ConflictError, match="ALREADY_APPROVED"):
            a.write.record_approval_action(ticket, action, OPERATOR, "late")


def test_bad_missing_old_and_expired_tokens(a, db, ticket):
    with pytest.raises(e.ConflictError, match="REVIEW_NOT_STARTED"):
        a.write.record_approval_action(ticket, "APPROVE", OPERATOR, "x", review_token="t" * 43)
    old = token_for(a, ticket)
    new = token_for(a, ticket)
    for token in (old, None, "", new + "x"):
        with pytest.raises(e.RefusedError, match="REVIEW_TOKEN_INVALID"):
            a.write.record_approval_action(ticket, "APPROVE", OPERATOR, "x", review_token=token)
    execute(db, "UPDATE control_approval_tickets SET token_expires_at = now()")
    with pytest.raises(e.ExpiredError, match="REVIEW_TOKEN_EXPIRED"):
        a.write.record_approval_action(ticket, "APPROVE", OPERATOR, "x", review_token=new)
    assert a.read.approvals()[0]["state"] == "IN_REVIEW"


def test_same_action_same_ticket_until_closed(a, system, ticket):
    assert system.open_ticket("tenant-a", "CONSENT_CONFLICT", "acct-1", "act-1") == ticket
    assert system.open_ticket("tenant-b", "CONSENT_CONFLICT", "acct-1", "act-1") != ticket
    a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", ADMIN, "stop")
    assert system.open_ticket("tenant-a", "CONSENT_CONFLICT", "acct-1", "act-1") != ticket


def test_abort_frees_locks_and_stops_the_worker(a, db, eac, system):
    job, engine = job_for(db, 1), upe(db, eac)
    permit = engine.authorize(job).permit
    assert scalar(db, "SELECT count(*) FROM prospect_locks") == 1
    ticket = system.open_ticket("tenant-a", "COMPLIANCE_REVIEW_HOLD", job.job_id, "act-1")
    r = a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", OPERATOR, "stop")
    assert r.data["locks_released"] is True and scalar(db, "SELECT count(*) FROM prospect_locks") == 0
    assert scalar(db, "SELECT lease_owner FROM account_pools") is None
    assert scalar(db, "SELECT count(*) FROM transactional_outbox WHERE topic = 'eac.unlock'") == 1
    provider = h.RecordingProvider()
    with pytest.raises(StaleWorkerError):
        engine.dispatch(job, permit, provider)
    assert provider.sent == [] and mbc.get_job(db, job.job_id).state == "ABORTED"
    assert a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", OPERATOR, "stop").replayed


def test_abort_never_touches_a_send_in_flight_or_unknown(a, db, eac, system):
    job, _ = unknown_send(db, eac)
    ticket = system.open_ticket("tenant-a", "UNKNOWN_SEND_RECONCILIATION", job, "act-1")
    a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", OPERATOR, "stop")
    assert mbc.get_job(db, job).state == "RECONCILIATION_REQUIRED"
    execute(db, "UPDATE mbc_jobs SET state = 'DISPATCHING'")
    r = a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", OPERATOR, "stop")
    assert r.data["locks_released"] is False and mbc.get_job(db, job).state == "DISPATCHING"


def test_late_action_expires_the_ticket_and_frees_locks(a, db, eac, system):
    job = job_for(db, 1)
    upe(db, eac).authorize(job)
    ticket = system.open_ticket("tenant-a", "CONSENT_CONFLICT", job.job_id, "act-1")
    execute(db, "UPDATE control_approval_tickets SET deadline = now()")
    assert a.read.approvals()[0]["state"] == "EXPIRED_AUTO_ABORT"
    for _ in range(2):
        with pytest.raises(e.ExpiredError, match="TICKET_EXPIRED"):
            a.write.record_approval_action(ticket, "REQUEST_TOKEN", OPERATOR, "late")
    assert scalar(db, "SELECT state FROM control_approval_tickets") == "EXPIRED_AUTO_ABORT"
    assert scalar(db, "SELECT count(*) FROM prospect_locks") == 0


def test_unknown_action(a, ticket):
    with pytest.raises(e.ConflictError, match="ACTION_INVALID"):
        a.write.record_approval_action(ticket, "DELETE", ADMIN, "x")
