"""Kill switch, pause and onboarding writes."""
import threading

import pytest

from core_os import mbc, outbox
from core_os.db_repositories import errors as e
from core_os.upe import retry
from tests import helpers as h

from .conftest import ADMIN, OPERATOR
from .flows import execute, job_for, scalar, upe


def test_kill_switch_reaches_the_eac(a, conns, eac, db):
    push = lambda: not outbox.run_once(conns, eac).failed  # noqa: E731
    r = a.write.toggle_kill_switch(True, ADMIN, "incident", sync_push=push)
    assert r.data == {"engaged": True, "pushed": True} and eac.state.kill_switch is True
    assert a.read.overview()["kill_switch_engaged"] is True and r.audit.target_id == "global"
    a.write.toggle_kill_switch(False, ADMIN, "incident over", sync_push=push)
    assert eac.state.kill_switch is False and scalar(db, "SELECT version FROM control_kill_switch") == 2


def test_failed_push_keeps_the_change_for_the_next_run(a, conns, eac):
    eac.fault = "unreachable"
    r = a.write.toggle_kill_switch(True, ADMIN, "incident", sync_push=lambda: not outbox.run_once(conns, eac).failed)
    assert r.data["pushed"] is False and eac.state.kill_switch is False
    eac.fault = None
    outbox.run_once(conns, eac)
    assert eac.state.kill_switch is True

    def boom():
        raise RuntimeError
    assert a.write.toggle_kill_switch(True, ADMIN, "again", sync_push=boom).data["pushed"] is False


def test_kill_switch_is_admin_only_and_strictly_boolean(a, db):
    with pytest.raises(e.ConflictError, match="ROLE_NOT_ALLOWED"):
        a.write.toggle_kill_switch(True, OPERATOR, "no")
    with pytest.raises(e.ConflictError, match="INVALID"):
        a.write.toggle_kill_switch("off", ADMIN, "no")
    assert scalar(db, "SELECT count(*) FROM transactional_outbox") == 0


def test_kill_switch_replay(a, db):
    one = a.write.toggle_kill_switch(True, ADMIN, "incident", idempotency_key="k1")
    two = a.write.toggle_kill_switch(True, ADMIN, "incident", idempotency_key="k1")
    assert two.replayed and two.audit == one.audit and scalar(db, "SELECT count(*) FROM transactional_outbox") == 1
    with pytest.raises(e.ConflictError, match="ALREADY_RECORDED_DIFFERENTLY"):
        a.write.toggle_kill_switch(True, ADMIN, "another reason", idempotency_key="k1")


@pytest.mark.parametrize("reason", ["mail to person@mail.test", "call +91 98765 43210"])
def test_change_and_audit_are_atomic(a, db, reason):
    """The audit row is refused last, so everything before it must roll back."""
    h.seed_account(db)
    with pytest.raises(e.ConflictError, match="REASON_HAS_CONTACT_DATA"):
        a.write.toggle_kill_switch(True, ADMIN, reason)
    with pytest.raises(e.ConflictError, match="REASON_HAS_CONTACT_DATA"):
        a.write.pause_or_resume_channel("mail", True, ADMIN, reason)
    for table in ("control_kill_switch", "transactional_outbox", "control_channel_state", "admin_audit_log"):
        assert scalar(db, f"SELECT count(*) FROM {table}") == 0


def test_pause_really_stops_the_engine(a, db, eac):
    ready, engine = job_for(db, 1), upe(db, eac)
    permit = engine.authorize(ready).permit  # authorized before the pause
    waiting = job_for(db, 2, account="acct-2")
    a.write.pause_or_resume_channel("mail", True, OPERATOR, "bounce spike")
    provider = h.RecordingProvider()
    assert engine.dispatch(ready, permit, provider).status == "HOLD"
    assert engine.authorize(waiting).verdict == "HOLD" and provider.sent == []
    a.write.pause_or_resume_channel("mail", False, OPERATOR, "bounces are normal")
    assert engine.dispatch(ready, permit, provider).status == "ACCEPTED" and len(provider.sent) == 1


def test_pause_of_one_tenant_does_not_stop_another(a, b, db, eac):
    h.seed_account(db)
    job = job_for(db, 2, "mail-b2", "acct-2")
    a.write.pause_or_resume_channel("mail", True, OPERATOR, "only tenant a")
    assert upe(db, eac).authorize(job).verdict == "ALLOW"


def test_pause_state_reason_and_unknown_channel(a, db):
    h.seed_account(db)
    a.write.pause_or_resume_channel("mail", True, OPERATOR, "bounce spike")
    since = a.read.gates()["channels"][0]["since"]
    r = a.write.pause_or_resume_channel("mail", True, OPERATOR, "still bouncing", idempotency_key="p2")
    again = a.write.pause_or_resume_channel("mail", True, OPERATOR, "still bouncing", idempotency_key="p2")
    state = a.read.gates()["channels"][0]
    assert (state["paused"], state["reason"], state["since"]) == (True, "still bouncing", since)
    assert again.replayed and again.audit == r.audit
    with pytest.raises(e.NotFoundError, match="CHANNEL_NOT_FOUND"):
        a.write.pause_or_resume_channel("fax", True, OPERATOR, "no such")


def test_onboarding_is_idempotent_until_closed(a, b, db):
    one = a.write.record_onboarding_request("mail", "acct-9", OPERATOR, "new mailbox")
    two = a.write.record_onboarding_request("mail", "acct-9", ADMIN, "asked again")
    other = b.write.record_onboarding_request("mail", "acct-9", OPERATOR, "new mailbox")
    assert two.replayed and two.data == one.data and two.audit == one.audit
    assert other.data["onboarding_id"] != one.data["onboarding_id"]
    execute(db, "UPDATE control_onboarding_requests SET status = 'REJECTED'")
    assert a.write.record_onboarding_request("mail", "acct-9", OPERATOR, "retry").replayed is False


def test_parallel_onboarding_creates_one(a, db):
    ids, start = [], threading.Barrier(6)

    def go():
        start.wait()
        ids.append(a.write.record_onboarding_request("mail", "acct-9", OPERATOR, "same").data["onboarding_id"])
    threads = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(ids) == 6 and len(set(ids)) == 1 and scalar(db, "SELECT count(*) FROM admin_audit_log") == 1


def test_held_job_can_be_retried_after_an_abort_never(db, eac, a, system):
    job = job_for(db, 1)
    ticket = system.open_ticket("tenant-a", "COMPLIANCE_REVIEW_HOLD", job.job_id, "k")
    a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", OPERATOR, "wrong contact")
    assert retry(db, job.job_id) is False and mbc.get_job(db, job.job_id).state == "ABORTED"
