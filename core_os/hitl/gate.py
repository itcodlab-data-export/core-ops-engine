"""HITL gate: review tickets, lifecycle and the 15 minute auto-abort sweeper.

Abort and expiry always call the action's lock-release callback (account lease, prospect locks); a
callback that raises is retried on every sweep until it succeeds, each try audited. Approval only hands
control back; the caller still goes through UPE. One re-entrant lock: sweep and review never race.
"""
from __future__ import annotations

import threading
import time
import uuid
from typing import Callable, Iterable

from core_os.hitl.audit import AuditLog
from core_os.hitl.errors import InvalidReviewToken, InvalidTransitionError, TicketExpiredError, UnknownTicketError
from core_os.hitl.models import RELEASING_STATES, TICKET_TTL_S, HitlTicket, TicketState, check_ref
from core_os.hitl.tokens import ReviewTokenIssuer
from core_os.hitl.triggers import HitlTrigger

ReleaseLocks = Callable[[HitlTicket], None]
SYSTEM = "system"


class HitlGate:
    def __init__(self, tokens: ReviewTokenIssuer, *, audit: AuditLog | None = None,
                 clock: Callable[[], float] = time.time, ttl_s: int = TICKET_TTL_S) -> None:
        self.tokens, self._clock, self.ttl_s = tokens, clock, ttl_s
        self.audit = audit if audit is not None else AuditLog()
        self._tickets: dict[str, HitlTicket] = {}
        self._active: dict[tuple[str, str], str] = {}  # (tenant_id, action_key) -> latest ticket id
        self._release: dict[str, ReleaseLocks] = {}  # callbacks still owed one successful call
        self._lock = threading.RLock()

    def get(self, ticket_id: str, *, tenant_id: str | None = None) -> HitlTicket:
        """A ticket of another tenant reads exactly like an unknown one (D3 tenant isolation)."""
        with self._lock:
            ticket = self._tickets.get(ticket_id)
            if ticket is None or (tenant_id is not None and ticket.tenant_id != tenant_id):
                raise UnknownTicketError(ticket_id)
            return ticket

    def for_tenant(self, tenant_id: str) -> "TenantHitl":
        """The view a caller with one tenant gets: every call checks that the ticket is that tenant's."""
        return TenantHitl(self, check_ref("tenant_id", tenant_id))

    def pending_releases(self) -> tuple[str, ...]:
        with self._lock:
            owed = [self._tickets[t] for t in self._release if self._tickets[t].state in RELEASING_STATES]
            return tuple(t.ticket_id for t in sorted(owed, key=lambda t: (t.deadline, t.ticket_id)))

    def open(self, trigger: HitlTrigger, *, tenant_id: str, subject_ref: str, action_key: str,
             release_locks: ReleaseLocks) -> HitlTicket:
        """Hold an action for review. Same tenant + action while a ticket is live = the same ticket."""
        if not callable(release_locks):
            raise ValueError("release_locks callback is required")
        with self._lock:
            key = (check_ref("tenant_id", tenant_id), check_ref("action_key", action_key))
            if key in self._active and not self._tickets[self._active[key]].is_terminal:
                return self._tickets[self._active[key]]
            ticket = HitlTicket(ticket_id=f"hitl_{uuid.uuid4().hex}", trigger=HitlTrigger(trigger),
                                tenant_id=tenant_id, subject_ref=subject_ref, action_key=action_key,
                                opened_at=self._clock(), ttl_s=self.ttl_s)
            self._tickets[ticket.ticket_id] = ticket
            self._active[key] = ticket.ticket_id
            self._release[ticket.ticket_id] = release_locks
            self._log(ticket.ticket_id, "OPENED", SYSTEM, to_state=ticket.state.value, detail=ticket.trigger.value)
            return ticket

    def begin_review(self, ticket_id: str, *, reviewer: str, tenant_id: str | None = None) -> str:
        """OPEN -> IN_REVIEW and hand the reviewer a one-time token. Already in review: a fresh token."""
        check_ref("reviewer", reviewer)
        with self._lock:
            self.get(ticket_id, tenant_id=tenant_id)  # another tenant's ticket = unknown
            ticket = self._live(ticket_id)
            if ticket.state is TicketState.OPEN:
                self._move(ticket, TicketState.IN_REVIEW, reviewer)
            token = self.tokens.issue(ticket_id)
            self._log(ticket_id, "REVIEW_TOKEN_ISSUED", reviewer)
            return token

    def approve(self, ticket_id: str, *, token: str, reviewer: str, tenant_id: str | None = None) -> HitlTicket:
        """IN_REVIEW -> APPROVED after burning the token. Approving an approved ticket is a no-op."""
        check_ref("reviewer", reviewer)
        with self._lock:
            self.get(ticket_id, tenant_id=tenant_id)  # another tenant's ticket = unknown
            ticket = self._live(ticket_id, idempotent=TicketState.APPROVED)
            if ticket.state is TicketState.APPROVED:
                return ticket
            if ticket.state is not TicketState.IN_REVIEW:
                raise InvalidTransitionError(f"{ticket_id} is {ticket.state.value}, review not started")
            try:
                self.tokens.redeem(ticket_id, token)
            except InvalidReviewToken as exc:
                self._log(ticket_id, "REVIEW_TOKEN_REJECTED", reviewer, detail=str(exc))
                raise
            self._release.pop(ticket_id, None)  # approved: the resumed action keeps its locks
            return self._move(ticket, TicketState.APPROVED, reviewer)

    def abort(self, ticket_id: str, *, actor: str, reason: str, tenant_id: str | None = None) -> HitlTicket:
        """Abort a live ticket and release its locks. Aborting an aborted ticket only retries the release."""
        check_ref("actor", actor)
        with self._lock:
            self.get(ticket_id, tenant_id=tenant_id)  # another tenant's ticket = unknown
            ticket = self._live(ticket_id, idempotent=TicketState.ABORTED)
            if ticket.state is not TicketState.ABORTED:
                self.tokens.revoke(ticket_id)
                ticket = self._move(ticket, TicketState.ABORTED, actor, reason=reason)
            self._run_releases([ticket_id])
            return self._tickets[ticket_id]

    def sweep(self) -> tuple[HitlTicket, ...]:  # auto-abort past-TTL tickets, oldest deadline first
        with self._lock:
            now = self._clock()
            due = sorted((t for t in self._tickets.values() if not t.is_terminal and t.expired_at(now)),
                         key=lambda t: (t.deadline, t.ticket_id))
            expired = tuple(self._expire(t) for t in due)
            self._run_releases(self.pending_releases())
        return expired

    def _live(self, ticket_id: str, idempotent: TicketState | None = None) -> HitlTicket:  # TTL over: abort+raise
        ticket = self.get(ticket_id)
        if ticket.state is idempotent:
            return ticket
        if not ticket.is_terminal and ticket.expired_at(self._clock()):
            ticket = self._expire(ticket)
        if ticket.state is TicketState.EXPIRED_AUTO_ABORT:
            self._run_releases([ticket_id])
            raise TicketExpiredError(f"{ticket_id} passed its {ticket.ttl_s}s TTL and was auto-aborted")
        if ticket.is_terminal:
            raise InvalidTransitionError(f"{ticket_id} is already {ticket.state.value}")
        return ticket

    def _expire(self, ticket: HitlTicket) -> HitlTicket:
        self.tokens.revoke(ticket.ticket_id)
        return self._move(ticket, TicketState.EXPIRED_AUTO_ABORT, SYSTEM, reason="ttl")

    def _move(self, ticket: HitlTicket, new: TicketState, actor: str, reason: str | None = None) -> HitlTicket:
        moved = ticket.moved_to(new, at=self._clock(), reviewer=None if actor == SYSTEM else actor, reason=reason)
        self._tickets[ticket.ticket_id] = moved
        self._log(ticket.ticket_id, "STATE_CHANGED", actor, from_state=ticket.state.value, to_state=new.value,
                  detail=reason or "")
        return moved

    def _run_releases(self, ticket_ids: Iterable[str]) -> None:
        for ticket_id in ticket_ids:
            if self._tickets[ticket_id].state not in RELEASING_STATES or ticket_id not in self._release:
                continue
            callback = self._release.pop(ticket_id)
            try:
                callback(self._tickets[ticket_id])
            except Exception as exc:  # noqa: BLE001 - any failure is kept and retried on the next sweep
                self._release[ticket_id] = callback
                self._log(ticket_id, "LOCK_RELEASE_FAILED", SYSTEM, detail=type(exc).__name__)
            else:
                self._log(ticket_id, "LOCKS_RELEASED", SYSTEM)

    def _log(self, ticket_id: str, event: str, actor: str, **fields) -> None:
        self.audit.append(ticket_id=ticket_id, event=event, actor=actor, at=self._clock(), **fields)


class TenantHitl:
    """HitlGate bound to one tenant. Ticket ids of other tenants raise UnknownTicketError."""

    def __init__(self, gate: HitlGate, tenant_id: str) -> None:
        self._gate, self.tenant_id = gate, tenant_id

    def open(self, trigger: HitlTrigger, **kw) -> HitlTicket:
        return self._gate.open(trigger, tenant_id=self.tenant_id, **kw)

    def get(self, ticket_id: str) -> HitlTicket:
        return self._gate.get(ticket_id, tenant_id=self.tenant_id)

    def begin_review(self, ticket_id: str, **kw) -> str:
        return self._gate.begin_review(ticket_id, tenant_id=self.tenant_id, **kw)

    def approve(self, ticket_id: str, **kw) -> HitlTicket:
        return self._gate.approve(ticket_id, tenant_id=self.tenant_id, **kw)

    def abort(self, ticket_id: str, **kw) -> HitlTicket:
        return self._gate.abort(ticket_id, tenant_id=self.tenant_id, **kw)
