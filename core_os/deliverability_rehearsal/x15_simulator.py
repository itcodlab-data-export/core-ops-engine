"""Deterministic X15 Sent-folder rehearsal: one dispatch, a scripted folder, a state machine.

States: RECONCILIATION_REQUIRED (start) -> PROVIDER_CONFIRMED_SENT or PROVIDER_CONFIRMED_ABSENT.
- found (matching Message-ID + recipient)  -> SENT (terminal; never moves again)
- nothing found after the grace window     -> ABSENT
- probe timeout / error / odd answer       -> stays REQUIRED, escalated to a human
- a message that appears after ABSENT      -> LATE_ARRIVAL_CONFLICT: back to REQUIRED, escalated,
  because an abort may already have been decided on a wrong premise
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

SENT, ABSENT, REQUIRED = "PROVIDER_CONFIRMED_SENT", "PROVIDER_CONFIRMED_ABSENT", "RECONCILIATION_REQUIRED"
GRACE = timedelta(minutes=30)


class ProbeTimeout(Exception):
    """The simulated Sent-folder probe timed out."""


@dataclass
class SimulatedSentFolder:
    """In-memory Sent folder: (account, message_id) -> recipient token. Failures are scripted per call."""
    messages: dict[tuple[str, str], str] = field(default_factory=dict)
    fail_calls: set[int] = field(default_factory=set)  # 1-based call numbers that time out
    garbage_calls: set[int] = field(default_factory=set)  # call numbers that answer something odd
    calls: int = 0

    def deliver(self, account: str, message_id: str, recipient: str) -> None:
        self.messages[(account, message_id)] = recipient

    def probe(self, account: str, message_id: str) -> list[str] | object:
        self.calls += 1
        if self.calls in self.fail_calls:
            raise ProbeTimeout(f"probe {self.calls} timed out")
        if self.calls in self.garbage_calls:
            return {"unexpected": True}
        hit = self.messages.get((account, message_id))
        return [] if hit is None else [hit]


@dataclass(frozen=True)
class Step:
    at: datetime
    state: str
    reason: str
    escalate: bool


class X15Rehearsal:
    def __init__(self, folder: SimulatedSentFolder, account: str, message_id: str, recipient: str,
                 dispatched_at: datetime, grace: timedelta = GRACE) -> None:
        if dispatched_at.tzinfo is None or grace <= timedelta(0):
            raise ValueError("need an aware dispatch time and a positive grace window")
        self.folder, self.account, self.mid, self.recipient = folder, account, message_id, recipient
        self.dispatched_at, self.grace = dispatched_at, grace
        self.state, self.history = REQUIRED, []

    def _move(self, at: datetime, state: str, reason: str, escalate: bool = False) -> Step:
        self.state = state
        step = Step(at, state, reason, escalate)
        self.history.append(step)
        return step

    def check(self, at: datetime) -> Step:
        if at.tzinfo is None or at < self.dispatched_at:
            raise ValueError("check time must be aware and after dispatch")
        if self.state == SENT:
            return self._move(at, SENT, "ALREADY_CONFIRMED_SENT")
        try:
            found = self.folder.probe(self.account, self.mid)
        except ProbeTimeout:
            return self._move(at, REQUIRED, "PROBE_TIMEOUT", True)
        except Exception as exc:  # noqa: BLE001 - any probe failure fails closed
            return self._move(at, REQUIRED, f"PROBE_ERROR:{type(exc).__name__}", True)
        if not isinstance(found, list):
            return self._move(at, REQUIRED, "PROBE_ANSWER_INVALID", True)
        match = [r for r in found if r == self.recipient]
        if found and not match:
            return self._move(at, REQUIRED, "RECIPIENT_MISMATCH", True)
        if match and self.state == ABSENT:
            return self._move(at, REQUIRED, "LATE_ARRIVAL_CONFLICT", True)
        if match:
            return self._move(at, SENT, "FOUND_IN_SENT")
        if self.state == ABSENT or at >= self.dispatched_at + self.grace:
            return self._move(at, ABSENT, "ABSENT_AFTER_GRACE")
        return self._move(at, REQUIRED, "WITHIN_GRACE_WINDOW")

    def run(self, times: list[datetime]) -> list[Step]:
        return [self.check(t) for t in sorted(times)]
