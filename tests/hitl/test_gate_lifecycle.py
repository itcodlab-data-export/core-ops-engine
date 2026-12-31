from __future__ import annotations

import pytest

from core_os.hitl import (HitlTrigger, InvalidReviewToken, InvalidTransitionError, TicketState,
                          UnknownTicketError)


def _events(gate, ticket_id):
    return [e.event for e in gate.audit.for_ticket(ticket_id)]


@pytest.mark.parametrize("trigger", list(HitlTrigger))
def test_each_trigger_open_review_approve(gate, open_ticket, release, trigger):
    t = open_ticket(trigger=trigger, action_key=f"act-{trigger.value.lower()}")
    assert t.state is TicketState.OPEN and t.trigger is trigger
    token = gate.begin_review(t.ticket_id, reviewer="rev-1")
    assert gate.get(t.ticket_id).state is TicketState.IN_REVIEW
    done = gate.approve(t.ticket_id, token=token, reviewer="rev-1")
    assert done.state is TicketState.APPROVED and done.reviewer == "rev-1" and done.closed_at is not None
    assert release.calls == []  # approved action keeps its locks to resume
    assert _events(gate, t.ticket_id) == ["OPENED", "STATE_CHANGED", "REVIEW_TOKEN_ISSUED", "STATE_CHANGED"]
    assert gate.audit.verify()


@pytest.mark.parametrize("trigger", list(HitlTrigger))
def test_each_trigger_abort_releases_locks(gate, open_ticket, release, trigger):
    t = open_ticket(trigger=trigger)
    done = gate.abort(t.ticket_id, actor="rev-1", reason="owner-declined")
    assert done.state is TicketState.ABORTED and done.reason == "owner-declined"
    assert release.calls == [t.ticket_id]
    assert _events(gate, t.ticket_id)[-1] == "LOCKS_RELEASED"


def test_approve_needs_review_started(gate, open_ticket):
    t = open_ticket()
    with pytest.raises(InvalidTransitionError):
        gate.approve(t.ticket_id, token="x" * 43, reviewer="rev-1")


def test_wrong_token_is_rejected_and_audited(gate, open_ticket):
    t = open_ticket()
    token = gate.begin_review(t.ticket_id, reviewer="rev-1")
    with pytest.raises(InvalidReviewToken):
        gate.approve(t.ticket_id, token="not-the-token", reviewer="rev-1")
    assert gate.get(t.ticket_id).state is TicketState.IN_REVIEW
    assert "REVIEW_TOKEN_REJECTED" in _events(gate, t.ticket_id)
    gate.approve(t.ticket_id, token=token, reviewer="rev-1")


def test_duplicate_approve_is_idempotent(gate, open_ticket):
    t = open_ticket()
    token = gate.begin_review(t.ticket_id, reviewer="rev-1")
    first = gate.approve(t.ticket_id, token=token, reviewer="rev-1")
    n = len(gate.audit.events)
    assert gate.approve(t.ticket_id, token=token, reviewer="rev-1") == first
    assert len(gate.audit.events) == n


def test_duplicate_abort_releases_once(gate, open_ticket, release):
    t = open_ticket()
    first = gate.abort(t.ticket_id, actor="rev-1", reason="r")
    n = len(gate.audit.events)
    assert gate.abort(t.ticket_id, actor="rev-1", reason="r") == first
    assert release.calls == [t.ticket_id] and len(gate.audit.events) == n


def test_duplicate_open_returns_same_live_ticket(gate, open_ticket, release):
    a = open_ticket(action_key="act-dup")
    b = open_ticket(action_key="act-dup")
    assert a.ticket_id == b.ticket_id
    assert [e.event for e in gate.audit.events].count("OPENED") == 1
    other_tenant = open_ticket(action_key="act-dup", tenant_id="tenant-b")
    assert other_tenant.ticket_id != a.ticket_id
    gate.abort(a.ticket_id, actor="rev-1", reason="r")
    assert open_ticket(action_key="act-dup").ticket_id != a.ticket_id  # closed: a new decision is needed
    assert release.calls == [a.ticket_id]


@pytest.mark.parametrize("first", ["approve", "abort"])
def test_terminal_tickets_refuse_other_moves(gate, open_ticket, first):
    t = open_ticket()
    token = gate.begin_review(t.ticket_id, reviewer="rev-1")
    if first == "approve":
        gate.approve(t.ticket_id, token=token, reviewer="rev-1")
        with pytest.raises(InvalidTransitionError):
            gate.abort(t.ticket_id, actor="rev-1", reason="late")
    else:
        gate.abort(t.ticket_id, actor="rev-1", reason="r")
        with pytest.raises(InvalidTransitionError):
            gate.approve(t.ticket_id, token=token, reviewer="rev-1")
    with pytest.raises(InvalidTransitionError):
        gate.begin_review(t.ticket_id, reviewer="rev-1")


def test_abort_burns_outstanding_token(gate, open_ticket, issuer):
    t = open_ticket()
    gate.begin_review(t.ticket_id, reviewer="rev-1")
    gate.abort(t.ticket_id, actor="rev-1", reason="r")
    assert not issuer.has_pending(t.ticket_id)


def test_reissued_token_replaces_old_one(gate, open_ticket, fake_clock):
    t = open_ticket()
    old = gate.begin_review(t.ticket_id, reviewer="rev-1")
    fake_clock.advance(601)  # token dead, ticket still alive (15m)
    with pytest.raises(InvalidReviewToken):
        gate.approve(t.ticket_id, token=old, reviewer="rev-1")
    new = gate.begin_review(t.ticket_id, reviewer="rev-1")
    with pytest.raises(InvalidReviewToken):
        gate.approve(t.ticket_id, token=old, reviewer="rev-1")
    assert gate.approve(t.ticket_id, token=new, reviewer="rev-1").state is TicketState.APPROVED


def test_unknown_ticket_and_bad_inputs(gate, release):
    with pytest.raises(UnknownTicketError):
        gate.get("hitl_missing")
    with pytest.raises(ValueError):
        gate.open(HitlTrigger.CONSENT_CONFLICT, tenant_id="t", subject_ref="person@example.org", action_key="a",
                  release_locks=release)
    with pytest.raises(ValueError):
        gate.open(HitlTrigger.CONSENT_CONFLICT, tenant_id="t", subject_ref="s", action_key="a", release_locks=None)
    with pytest.raises(ValueError):
        gate.open("NOT_A_TRIGGER", tenant_id="t", subject_ref="s", action_key="a", release_locks=release)
    assert gate.audit.events == ()


def test_reviewer_must_be_opaque(gate, open_ticket):
    t = open_ticket()
    with pytest.raises(ValueError):
        gate.begin_review(t.ticket_id, reviewer="person@example.org")
    assert gate.get(t.ticket_id).state is TicketState.OPEN


# ---------------- D3: tenant isolation ----------------
class _TenantStore:
    """Adapter for the shared tenant contract: create = open, read = get, resolve = abort."""

    def __init__(self, gate) -> None:
        self.gate = gate

    def create(self, tenant: str, key: str) -> str:
        return self.gate.for_tenant(tenant).open(HitlTrigger.CONSENT_CONFLICT, subject_ref="s", action_key=key,
                                                 release_locks=lambda: None).ticket_id

    def read(self, tenant: str, record_id: str):
        return self.gate.for_tenant(tenant).get(record_id)

    def resolve(self, tenant: str, record_id: str):
        return self.gate.for_tenant(tenant).abort(record_id, actor="rev-1", reason="r")


def test_tickets_are_tenant_isolated(gate):
    from tests.security_chaos import contracts
    contracts.tenants_are_isolated(_TenantStore(gate))


def test_another_tenants_ticket_reads_as_unknown_for_every_call(gate):
    t = gate.for_tenant("tenant-b").open(HitlTrigger.CONSENT_CONFLICT, subject_ref="s", action_key="k",
                                         release_locks=lambda: None)
    a = gate.for_tenant("tenant-a")
    for call in (lambda: a.get(t.ticket_id), lambda: a.begin_review(t.ticket_id, reviewer="rev-1"),
                 lambda: a.approve(t.ticket_id, token="x" * 43, reviewer="rev-1"),
                 lambda: a.abort(t.ticket_id, actor="rev-1", reason="r")):
        with pytest.raises(UnknownTicketError):
            call()
    assert gate.get(t.ticket_id).state is TicketState.OPEN and _events(gate, t.ticket_id) == ["OPENED"]
