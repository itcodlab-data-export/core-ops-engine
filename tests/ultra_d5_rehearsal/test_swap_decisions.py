"""Wave 1: human decisions on standby swap tickets (queue, approve, reject, expire)."""
from dataclasses import replace

import pytest

from core_os.swap_approval_gate import ApprovalQueue, SwapRequestRejected
from core_os.swap_approval_gate.approval_queue import APPROVED, EXPIRED, REJECTED

from .support import H, NOW, queued, ticket


@pytest.mark.parametrize("change", [dict(auto_swap=True), dict(mailbox_changes=("acct-1",)), dict(status=APPROVED)])
def test_queue_refuses_tickets_that_would_act(change):
    with pytest.raises(SwapRequestRejected):
        ApprovalQueue().enqueue(replace(ticket(), **change))


def test_enqueue_is_idempotent():
    q, t = queued()
    assert q.enqueue(ticket()) is t and q.pending() == [t]


def test_unknown_ticket():
    with pytest.raises(SwapRequestRejected):
        ApprovalQueue().get("swp_missing")


def test_reject_records_reviewer():
    q, t = queued()
    d = q.decide(t.ticket_id, "REJECT", "reviewer-1", NOW + H)
    assert d.status == REJECTED and d.reviewer_ref == "reviewer-1" and d.execution == "NONE" and not q.pending()


def test_approve_is_manual_and_needs_fixed_cause():
    q, t = queued()
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, "APPROVE", "reviewer-1", NOW + H, chosen_standby="standby-us1.example")
    d = q.decide(t.ticket_id, "APPROVE", "reviewer-1", NOW + H, chosen_standby="standby-us1.example",
                 root_cause_fixed=True)
    assert d.status == APPROVED and d.execution == "MANUAL_BY_OPERATOR" and d.auto_swap is False
    assert d.mailbox_changes == ()


@pytest.mark.parametrize("pick", [None, "standby-in.example", "cold-a.example", "elsewhere.example"])
def test_approve_only_a_listed_candidate(pick):
    q, t = queued()
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, "APPROVE", "reviewer-1", NOW + H, chosen_standby=pick, root_cause_fixed=True)


@pytest.mark.parametrize("decision", ["", "approve", "AUTO", "SWAP", None])
def test_unknown_decision(decision):
    q, t = queued()
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, decision, "reviewer-1", NOW + H)


@pytest.mark.parametrize("ref", ["", "has space", "someone" + chr(64) + "corp.example", "-lead", None])
def test_reviewer_must_be_a_plain_ref(ref):
    q, t = queued()
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, "REJECT", ref, NOW + H)


@pytest.mark.parametrize("at", [NOW - H, NOW.replace(tzinfo=None)])
def test_decision_time_must_be_valid(at):
    q, t = queued()
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, "REJECT", "reviewer-1", at)


def test_ticket_decided_only_once():
    q, t = queued()
    q.decide(t.ticket_id, "REJECT", "reviewer-1", NOW + H)
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, "APPROVE", "reviewer-2", NOW + 2 * H, chosen_standby="standby-us1.example",
                 root_cause_fixed=True)


def test_expired_ticket_cannot_be_approved():
    q, t = queued()
    with pytest.raises(SwapRequestRejected):
        q.decide(t.ticket_id, "APPROVE", "reviewer-1", NOW + 73 * H, chosen_standby="standby-us1.example",
                 root_cause_fixed=True)
    assert q.get(t.ticket_id).status == EXPIRED and not q.pending()


def test_decision_at_ttl_edge_still_allowed():
    q, t = queued()
    assert q.decide(t.ticket_id, "REJECT", "reviewer-1", NOW + 72 * H).status == REJECTED


def test_pending_sorted_and_filtered():
    q = ApprovalQueue()
    a, b = q.enqueue(ticket(domain="cold-a.example")), q.enqueue(ticket(domain="cold-b.example"))
    q.decide(a.ticket_id, "REJECT", "reviewer-1", NOW + H)
    assert q.pending() == [b]
