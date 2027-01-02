"""AUDIT-1 P1: the approvals port of the control API must only see and act on its own tenant's HITL tickets."""
from __future__ import annotations

import pytest

from core_os.control_bridge import worker_adapters as w
from core_os.control_bridge.errors import NotFound
from core_os.hitl import HitlGate, HitlTrigger
from core_os.hitl.tokens import ReviewTokenIssuer


def gate_with_two_tenants():
    gate = HitlGate(ReviewTokenIssuer(b"audit-review-secret-" + b"s" * 24))
    mine = gate.open(HitlTrigger.CONSENT_CONFLICT, tenant_id="tenant-a", subject_ref="job-a", action_key="k-a",
                     release_locks=lambda t: None)
    theirs = gate.open(HitlTrigger.CONSENT_CONFLICT, tenant_id="tenant-b", subject_ref="job-b", action_key="k-b",
                       release_locks=lambda t: None)
    return gate, mine, theirs


def test_port_needs_a_tenant():
    with pytest.raises(TypeError):
        w.HitlApprovals(gate_with_two_tenants()[0])  # no tenant = no port (fail closed at wiring time)


def test_port_lists_only_its_tenant():
    gate, mine, theirs = gate_with_two_tenants()
    assert [t.ticket_id for t in w.HitlApprovals(gate, tenant_id="tenant-a").tickets()] == [mine.ticket_id]


@pytest.mark.parametrize("act", [
    lambda p, t: p.request_token(t, "control:admin"),
    lambda p, t: p.approve(t, "any-token", "control:admin"),
    lambda p, t: p.abort(t, "control:admin", "why")])
def test_other_tenants_ticket_reads_as_unknown(act):
    gate, mine, theirs = gate_with_two_tenants()
    with pytest.raises(NotFound):
        act(w.HitlApprovals(gate, tenant_id="tenant-a"), theirs.ticket_id)
    assert gate.get(theirs.ticket_id).state.value == "OPEN"  # untouched


def test_own_ticket_still_flows_end_to_end():
    gate, mine, _ = gate_with_two_tenants()
    port = w.HitlApprovals(gate, tenant_id="tenant-a")
    port.approve(mine.ticket_id, port.request_token(mine.ticket_id, "control:admin"), "control:admin")
    assert gate.get(mine.ticket_id).state.value == "APPROVED"
