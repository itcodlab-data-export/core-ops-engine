"""Deterministic standby-swap review tickets and their human decision. Fail closed on bad input."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

REGIONS = frozenset({"US", "IN", "UK"})
REASON = re.compile(r"^[A-Z][A-Z0-9_]{2,63}(?::[A-Za-z0-9_.\-]{1,64})?$")
DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,63}$")
TICKET_TTL = timedelta(hours=72)
PENDING, APPROVED, REJECTED, EXPIRED = "PENDING_HUMAN_REVIEW", "APPROVED_MANUAL", "REJECTED", "EXPIRED"


class SwapRequestRejected(ValueError):
    """The request or decision was refused. Nothing was queued or changed."""


@dataclass(frozen=True)
class SwapTicket:
    ticket_id: str
    domain: str
    region: str
    reasons: tuple[str, ...]
    candidates: tuple[str, ...]
    requested_at: datetime
    status: str = PENDING
    auto_swap: bool = False
    mailbox_changes: tuple[str, ...] = ()  # always empty: the gate never changes a live mailbox
    chosen_standby: str | None = None
    reviewer_ref: str | None = None
    decided_at: datetime | None = None
    execution: str = "NONE"  # MANUAL_BY_OPERATOR once approved; never automatic


def _domain(name: str) -> str:
    d = (name or "").strip().lower().rstrip(".")
    if not DOMAIN.match(d):
        raise SwapRequestRejected("domain is missing or malformed")
    return d


def build_ticket(domain: str, region: str, reasons: list[str], candidates: dict[str, str],
                 requested_at: datetime) -> SwapTicket:
    """candidates: standby domain -> its region. Only same-region, distinct domains are kept."""
    d = _domain(domain)
    if region not in REGIONS:
        raise SwapRequestRejected("region missing or not supported")
    if not reasons or not all(isinstance(r, str) and REASON.match(r) for r in reasons):
        raise SwapRequestRejected("at least one machine reason code is required")
    if requested_at.tzinfo is None:
        raise SwapRequestRejected("requested_at needs a timezone")
    picks = sorted({_domain(c) for c, reg in candidates.items() if reg == region} - {d})
    body = "|".join([d, region, ",".join(sorted(set(reasons))), requested_at.isoformat()])
    tid = "swp_" + hashlib.sha256(body.encode()).hexdigest()[:24]
    return SwapTicket(tid, d, region, tuple(sorted(set(reasons))), tuple(picks), requested_at)


class ApprovalQueue:
    """In-memory queue. A ticket is decided once, by a named human reviewer, before it expires."""

    def __init__(self) -> None:
        self._tickets: dict[str, SwapTicket] = {}

    def enqueue(self, ticket: SwapTicket) -> SwapTicket:
        if ticket.auto_swap or ticket.mailbox_changes or ticket.status != PENDING:
            raise SwapRequestRejected("only fresh human-review tickets may be queued")
        return self._tickets.setdefault(ticket.ticket_id, ticket)  # idempotent

    def get(self, ticket_id: str) -> SwapTicket:
        if ticket_id not in self._tickets:
            raise SwapRequestRejected("unknown ticket")
        return self._tickets[ticket_id]

    def pending(self) -> list[SwapTicket]:
        return sorted((t for t in self._tickets.values() if t.status == PENDING), key=lambda t: t.ticket_id)

    def decide(self, ticket_id: str, decision: str, reviewer_ref: str, at: datetime, *,
               chosen_standby: str | None = None, root_cause_fixed: bool = False) -> SwapTicket:
        t = self.get(ticket_id)
        if t.status != PENDING:
            raise SwapRequestRejected(f"ticket already {t.status}")
        if at.tzinfo is None or at < t.requested_at:
            raise SwapRequestRejected("decision time is invalid")
        if not REF.match(reviewer_ref or "") or "@" in reviewer_ref:
            raise SwapRequestRejected("a reviewer reference (no email) is required")
        if at - t.requested_at > TICKET_TTL:
            self._tickets[ticket_id] = replace(t, status=EXPIRED, decided_at=at)
            raise SwapRequestRejected("ticket expired; raise a new one")
        if decision == "REJECT":
            new = replace(t, status=REJECTED, reviewer_ref=reviewer_ref, decided_at=at)
        elif decision == "APPROVE":
            if not root_cause_fixed:
                raise SwapRequestRejected("the cause must be fixed before a swap is approved")
            if chosen_standby not in t.candidates:
                raise SwapRequestRejected("approve one of the listed same-region candidates")
            new = replace(t, status=APPROVED, reviewer_ref=reviewer_ref, decided_at=at,
                          chosen_standby=chosen_standby, execution="MANUAL_BY_OPERATOR")
        else:
            raise SwapRequestRejected("decision must be APPROVE or REJECT")
        self._tickets[ticket_id] = new
        return new
