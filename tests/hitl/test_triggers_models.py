from __future__ import annotations

import dataclasses

import pytest

from core_os.hitl import TERMINAL_STATES, HitlTicket, HitlTrigger, InvalidTransitionError, TicketState
from core_os.hitl.models import ALLOWED, TICKET_TTL_S
from core_os.hitl.triggers import ALL_TRIGGERS

EXPECTED = ["MANUAL_AUTH_RECONSENT", "TWO_FACTOR_OWNER_VERIFY", "COMPLIANCE_REVIEW_HOLD",
            "UNKNOWN_SEND_RECONCILIATION", "CONSENT_CONFLICT", "ACCOUNT_OWNERSHIP_MISMATCH",
            "REPEATED_SECURITY_FAILURES"]


def _ticket(**kw) -> HitlTicket:
    base = dict(ticket_id="hitl_x", trigger=HitlTrigger.CONSENT_CONFLICT, tenant_id="tenant-a",
                subject_ref="subj-1", action_key="act-1", opened_at=100.0)
    base.update(kw)
    return HitlTicket(**base)


def test_exactly_the_seven_mandatory_triggers():
    assert [t.value for t in HitlTrigger] == EXPECTED
    assert len(ALL_TRIGGERS) == 7


@pytest.mark.parametrize("trigger", list(HitlTrigger))
def test_every_trigger_has_a_description_and_builds_a_ticket(trigger):
    assert trigger.description
    assert _ticket(trigger=trigger).trigger is trigger


def test_ticket_is_immutable():
    t = _ticket()
    with pytest.raises(dataclasses.FrozenInstanceError):
        t.state = TicketState.APPROVED  # type: ignore[misc]


def test_ticket_defaults_and_deadline():
    t = _ticket()
    assert t.state is TicketState.OPEN and t.ttl_s == TICKET_TTL_S == 900
    assert t.deadline == 1000.0
    assert not t.expired_at(999.999) and t.expired_at(1000.0)


@pytest.mark.parametrize("field,value", [("subject_ref", "person@example.org"), ("tenant_id", ""),
                                         ("action_key", "a" * 129), ("ticket_id", "has space"),
                                         ("reviewer", "bad/ref")])
def test_refs_must_be_opaque(field, value):
    with pytest.raises(ValueError):
        _ticket(**{field: value})


def test_trigger_must_be_enum_and_ttl_positive():
    with pytest.raises(ValueError):
        _ticket(trigger="CONSENT_CONFLICT")
    with pytest.raises(ValueError):
        _ticket(ttl_s=0)


ALL_MOVES = [(a, b) for a in TicketState for b in TicketState]


@pytest.mark.parametrize("src,dst", ALL_MOVES)
def test_state_machine_table(src, dst):
    t = dataclasses.replace(_ticket(), state=src)
    if dst in ALLOWED[src]:
        moved = t.moved_to(dst, at=200.0, reviewer="rev-1")
        assert moved.state is dst and t.state is src
        assert (moved.closed_at == 200.0) == (dst in TERMINAL_STATES)
    else:
        with pytest.raises(InvalidTransitionError):
            t.moved_to(dst, at=200.0)


def test_lifecycle_shape():
    assert ALLOWED[TicketState.OPEN] == {TicketState.IN_REVIEW, TicketState.ABORTED, TicketState.EXPIRED_AUTO_ABORT}
    assert ALLOWED[TicketState.IN_REVIEW] == {TicketState.APPROVED, TicketState.ABORTED,
                                              TicketState.EXPIRED_AUTO_ABORT}
    assert all(not ALLOWED[s] for s in TERMINAL_STATES)
