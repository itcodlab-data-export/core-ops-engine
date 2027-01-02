"""Immutable HITL ticket model and the lifecycle state machine.

OPEN -> IN_REVIEW -> APPROVED | ABORTED | EXPIRED_AUTO_ABORT  (OPEN may also abort or expire directly).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from enum import Enum

from core_os.hitl.errors import InvalidTransitionError
from core_os.hitl.triggers import HitlTrigger

TICKET_TTL_S = 15 * 60
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}$")  # opaque refs / HMACs only, never an address


class TicketState(str, Enum):
    OPEN = "OPEN"
    IN_REVIEW = "IN_REVIEW"
    APPROVED = "APPROVED"
    ABORTED = "ABORTED"
    EXPIRED_AUTO_ABORT = "EXPIRED_AUTO_ABORT"


TERMINAL_STATES = frozenset({TicketState.APPROVED, TicketState.ABORTED, TicketState.EXPIRED_AUTO_ABORT})
RELEASING_STATES = frozenset({TicketState.ABORTED, TicketState.EXPIRED_AUTO_ABORT})
ALLOWED: dict[TicketState, frozenset[TicketState]] = {
    TicketState.OPEN: frozenset({TicketState.IN_REVIEW, TicketState.ABORTED, TicketState.EXPIRED_AUTO_ABORT}),
    TicketState.IN_REVIEW: frozenset({TicketState.APPROVED, TicketState.ABORTED, TicketState.EXPIRED_AUTO_ABORT}),
    TicketState.APPROVED: frozenset(),
    TicketState.ABORTED: frozenset(),
    TicketState.EXPIRED_AUTO_ABORT: frozenset(),
}


def check_ref(name: str, value: str) -> str:
    if not isinstance(value, str) or not _REF.fullmatch(value):
        raise ValueError(f"{name} must be an opaque reference (letters, digits, : _ . -; max 128)")
    return value


@dataclass(frozen=True, slots=True)
class HitlTicket:
    ticket_id: str
    trigger: HitlTrigger
    tenant_id: str
    subject_ref: str
    action_key: str
    opened_at: float
    state: TicketState = TicketState.OPEN
    reviewer: str | None = None
    closed_at: float | None = None
    reason: str | None = None
    ttl_s: int = TICKET_TTL_S

    def __post_init__(self) -> None:
        if not isinstance(self.trigger, HitlTrigger):
            raise ValueError("trigger must be a HitlTrigger")
        for name in ("ticket_id", "tenant_id", "subject_ref", "action_key"):
            check_ref(name, getattr(self, name))
        if self.reviewer is not None:
            check_ref("reviewer", self.reviewer)
        if self.ttl_s <= 0:
            raise ValueError("ttl_s must be positive")

    @property
    def deadline(self) -> float:
        return self.opened_at + self.ttl_s

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def expired_at(self, now: float) -> bool:
        return now >= self.deadline

    def moved_to(self, new: TicketState, *, at: float, reviewer: str | None = None,
                 reason: str | None = None) -> "HitlTicket":
        if new not in ALLOWED[self.state]:
            raise InvalidTransitionError(f"{self.ticket_id}: {self.state.value} -> {new.value} not allowed")
        closed = at if new in TERMINAL_STATES else None
        return replace(self, state=new, reviewer=reviewer or self.reviewer, closed_at=closed,
                       reason=reason if reason is not None else self.reason)
