"""Append-only, hash-chained audit trail for HITL tickets.

Events are frozen; the log only appends and hands out tuples. verify() recomputes the chain,
so any edit to a past event is detected.
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import asdict, dataclass

GENESIS = "0" * 64


@dataclass(frozen=True, slots=True)
class AuditEvent:
    seq: int
    ticket_id: str
    event: str
    from_state: str | None
    to_state: str | None
    actor: str
    detail: str
    at: float
    prev_hash: str
    digest: str

    def body(self) -> dict:
        data = asdict(self)
        data.pop("digest")
        return data


def _hash(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

    def append(self, *, ticket_id: str, event: str, actor: str, at: float, from_state: str | None = None,
               to_state: str | None = None, detail: str = "") -> AuditEvent:
        with self._lock:
            prev = self._events[-1].digest if self._events else GENESIS
            body = {"seq": len(self._events) + 1, "ticket_id": ticket_id, "event": event,
                    "from_state": from_state, "to_state": to_state, "actor": actor, "detail": detail,
                    "at": at, "prev_hash": prev}
            ev = AuditEvent(**body, digest=_hash(body))
            self._events.append(ev)
            return ev

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def for_ticket(self, ticket_id: str) -> tuple[AuditEvent, ...]:
        return tuple(e for e in self.events if e.ticket_id == ticket_id)

    def verify(self, events: tuple[AuditEvent, ...] | None = None) -> bool:
        prev = GENESIS
        for i, ev in enumerate(self.events if events is None else events, start=1):
            if ev.seq != i or ev.prev_hash != prev or _hash(ev.body()) != ev.digest:
                return False
            prev = ev.digest
        return True
