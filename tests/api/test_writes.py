"""The write endpoints: effects, audit rows, idempotency."""
import pytest

from .fakes import KEY, OTHER_KEY
from .fakes_people import REVIEW_TOKEN

RESOLVE = "/reconciliation/job-1/resolve"
TICKET = "/approvals/hitl_1/action"


def code(response):
    return response.status_code, response.json()["error"]["code"]


@pytest.mark.parametrize("engaged,action", [(True, "KILL_SWITCH_ON"), (False, "KILL_SWITCH_OFF")])
def test_kill_switch(admin, ports, engaged, action):
    r = admin.post("/kill-switch", json={"engaged": engaged, "reason": "incident 12"})
    assert r.status_code == 200 and r.json()["sync"] == "PUSHED"
    assert ports.kill_switch.engaged is engaged and ports.sync_push.calls == 1
    audit = r.json()["audit"]
    assert (audit["action"], audit["actor"], audit["role"], audit["reason"]) == (
        action, "control:admin", "ADMIN", "incident 12")


@pytest.mark.parametrize("result", [False, None, 1, RuntimeError("eac down")])
def test_failed_push_is_reported_and_state_is_kept(admin, ports, result):
    ports.sync_push.result = result
    r = admin.post("/kill-switch", json={"engaged": True, "reason": "incident 12"})
    assert r.status_code == 200 and r.json()["sync"] == "PENDING_RETRY" and ports.kill_switch.engaged is True


def test_no_push_when_the_state_was_not_stored(admin, ports, monkeypatch):
    def boom(*_):
        raise RuntimeError("db down")
    monkeypatch.setattr(ports.kill_switch, "set", boom)
    assert code(admin.post("/kill-switch", json={"engaged": True, "reason": "x y z"})) == (503, "SERVICE_UNAVAILABLE")
    assert ports.sync_push.calls == 0


def test_pause_and_resume(operator, ports):
    for action, paused in (("PAUSE", True), ("PAUSE", True), ("RESUME", False)):
        r = operator.post("/channels/mail/pause", json={"action": action, "reason": "bounce spike"})
        assert r.status_code == 200 and r.json()["paused"] is paused and ports.gate_state.paused["mail"] is paused
        assert r.json()["audit"]["action"] == f"CHANNEL_{action}" and r.json()["audit"]["target"] == "mail"
    r = operator.post("/channels/nope/pause", json={"action": "PAUSE", "reason": "bounce spike"})
    assert code(r) == (404, "CHANNEL_NOT_FOUND")


@pytest.mark.parametrize("action,check,state", [("CONFIRM", "SENT", "CONFIRMED"), ("SAFE_ABORT", "NOT_SENT", "ABORTED")])
def test_resolve_then_replay_writes_once(operator, ports, action, check, state):
    ports.reconciliation.check = check
    body = {"action": action, "idempotency_key": KEY}
    first, again = operator.post(RESOLVE, json=body), operator.post(RESOLVE, json=body)
    assert first.status_code == again.status_code == 200
    assert (first.json()["state"], first.json()["replayed"], again.json()["replayed"]) == (state, False, True)
    assert again.json()["audit"] == first.json()["audit"]
    assert ports.reconciliation.writes == 1 and len(ports.audit.rows) == 1


@pytest.mark.parametrize("action,check,why", [
    ("CONFIRM", "NOT_SENT", "PROVIDER_CHECK_DISAGREES"), ("SAFE_ABORT", "SENT", "PROVIDER_CHECK_DISAGREES"),
    ("CONFIRM", "UNKNOWN", "PROVIDER_CHECK_REQUIRED"), ("SAFE_ABORT", "UNKNOWN", "PROVIDER_CHECK_REQUIRED"),
    ("CONFIRM", None, "PROVIDER_CHECK_REQUIRED")])
def test_operator_cannot_overrule_the_provider_check(operator, ports, action, check, why):
    ports.reconciliation.check = check
    assert code(operator.post(RESOLVE, json={"action": action, "idempotency_key": KEY})) == (409, why)
    assert ports.reconciliation.writes == 0


@pytest.mark.parametrize("state,why", [("ABORTED", "ALREADY_RESOLVED"), ("DISPATCHING", "NOT_RECONCILABLE"),
                                       ("UNKNOWN", "NOT_RECONCILABLE"), ("ACCEPTED", "NOT_RECONCILABLE")])
def test_resolve_only_from_reconciliation_required(operator, ports, state, why):
    ports.reconciliation.state = state
    assert code(operator.post(RESOLVE, json={"action": "CONFIRM", "idempotency_key": KEY})) == (409, why)
    assert ports.reconciliation.writes == 0


def test_resolve_wrong_key_or_job(operator, ports):
    body = {"action": "CONFIRM", "idempotency_key": OTHER_KEY}
    assert code(operator.post(RESOLVE, json=body)) == (409, "IDEMPOTENCY_KEY_MISMATCH")
    assert code(operator.post("/reconciliation/job-9/resolve", json=body)) == (404, "JOB_NOT_FOUND")
    assert ports.reconciliation.writes == 0


def test_approval_token_then_approve(operator):
    r = operator.post(TICKET, json={"action": "REQUEST_TOKEN"})
    assert r.json()["state"] == "IN_REVIEW" and r.headers["cache-control"] == "no-store"
    assert code(operator.post(TICKET, json={"action": "APPROVE", "review_token": "w" * 20})) == (
        403, "REVIEW_TOKEN_INVALID")
    r = operator.post(TICKET, json={"action": "APPROVE", "review_token": r.json()["review_token"]})
    assert (r.status_code, r.json()["state"], r.json()["review_token"]) == (200, "APPROVED", None)


def test_approval_order_abort_and_unknown_ticket(operator):
    assert code(operator.post(TICKET, json={"action": "APPROVE", "review_token": REVIEW_TOKEN})) == (
        409, "REVIEW_NOT_STARTED")
    r = operator.post(TICKET, json={"action": "ABORT_RELEASE_LOCKS", "reason": "wrong contact"})
    assert (r.json()["state"], r.json()["locks_released"]) == ("ABORTED", True)
    assert r.json()["audit"]["reason"] == "wrong contact"
    assert code(operator.post("/approvals/hitl_9/action", json={"action": "REQUEST_TOKEN"})) == (404, "TICKET_NOT_FOUND")


def test_onboarding_is_idempotent_across_callers(operator, admin, ports):
    body = {"channel": "mail", "account_ref": "acct-2", "owner_authorized": True}
    first, again = operator.post("/onboarding/start", json=body), admin.post("/onboarding/start", json=body)
    assert first.status_code == again.status_code == 202 and first.json() == again.json()
    assert len(ports.audit.rows) == 1
