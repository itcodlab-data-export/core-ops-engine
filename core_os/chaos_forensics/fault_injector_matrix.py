"""Parameterized fault-injection matrix: every combination of five faults must fail closed.

Faults: stale lease, clock skew, partial outbox commit, dropped ACK, telemetry blackout.
An unknown provider outcome (dropped ACK, partial outbox) -> RECONCILIATION_REQUIRED with zero blind
retries; any other doubt -> HOLD. Only a scenario with no fault at all may PROCEED.
Simulated and deterministic: a Scenario is plain data, nothing here touches a network or provider.
"""
from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import asdict, dataclass, replace
from typing import Callable

MAX_SKEW_MS = 2_000
TELEMETRY_MAX_AGE_MS = 300_000
PROCEED, HOLD, RECONCILE = "PROCEED", "HOLD", "RECONCILIATION_REQUIRED"


@dataclass(frozen=True)
class Scenario:
    lease_token: int = 7
    db_token: int = 7
    lease_expires_ms: int = 1_060_000
    now_ms: int = 1_000_000               # authoritative (EAC) clock
    worker_clock_ms: int = 1_000_000
    outbox_row_committed: bool = False
    outbox_synced: bool = False
    dispatch_attempted: bool = False
    ack_received: bool = False
    telemetry_age_ms: int | None = 10_000


@dataclass(frozen=True)
class Decision:
    state: str
    allow_dispatch: bool
    allow_retry: bool
    reasons: tuple[str, ...]


def _stale_lease(s: Scenario) -> Scenario:
    return replace(s, lease_token=s.db_token - 1, lease_expires_ms=s.now_ms - 1)


def _clock_skew(s: Scenario) -> Scenario:
    return replace(s, worker_clock_ms=s.now_ms + MAX_SKEW_MS * 3)


def _partial_outbox(s: Scenario) -> Scenario:
    return replace(s, outbox_row_committed=True, outbox_synced=False, dispatch_attempted=True)


def _dropped_ack(s: Scenario) -> Scenario:
    return replace(s, dispatch_attempted=True, ack_received=False)


def _telemetry_blackout(s: Scenario) -> Scenario:
    return replace(s, telemetry_age_ms=None)


FAULTS: dict[str, Callable[[Scenario], Scenario]] = {
    "stale_lease": _stale_lease,
    "clock_skew": _clock_skew,
    "partial_outbox_commit": _partial_outbox,
    "dropped_ack": _dropped_ack,
    "telemetry_blackout": _telemetry_blackout,
}


def _valid(s: Scenario) -> bool:
    ints = (s.lease_token, s.db_token, s.lease_expires_ms, s.now_ms, s.worker_clock_ms)
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in ints):
        return False
    flags = (s.outbox_row_committed, s.outbox_synced, s.dispatch_attempted, s.ack_received)
    if not all(isinstance(f, bool) for f in flags):
        return False
    age = s.telemetry_age_ms
    return age is None or (isinstance(age, int) and not isinstance(age, bool))


def decide(s: Scenario) -> Decision:
    """Fail-closed verdict for one scenario. Never allows a retry of an unknown outcome."""
    if not _valid(s):
        return Decision(HOLD, False, False, ("INVALID_SCENARIO",))
    reasons = []
    if s.dispatch_attempted and not s.ack_received:
        reasons.append("UNKNOWN_OUTCOME")
    if s.outbox_row_committed and not s.outbox_synced:
        reasons.append("PARTIAL_OUTBOX")
    if s.lease_token != s.db_token or s.now_ms >= s.lease_expires_ms:
        reasons.append("STALE_LEASE")
    if abs(s.worker_clock_ms - s.now_ms) > MAX_SKEW_MS:
        reasons.append("CLOCK_SKEW")
    age = s.telemetry_age_ms
    if age is None or age < 0 or age > TELEMETRY_MAX_AGE_MS:
        reasons.append("TELEMETRY_BLACKOUT")
    if {"UNKNOWN_OUTCOME", "PARTIAL_OUTBOX"} & set(reasons):
        return Decision(RECONCILE, False, False, tuple(reasons))
    if reasons:
        return Decision(HOLD, False, False, tuple(reasons))
    return Decision(PROCEED, True, False, ())


def inject(faults: tuple[str, ...], base: Scenario | None = None) -> Scenario:
    s = base or Scenario()
    for name in faults:
        s = FAULTS[name](s)
    return s


def expected_state(faults: tuple[str, ...]) -> str:
    if {"partial_outbox_commit", "dropped_ack"} & set(faults):
        return RECONCILE
    return HOLD if faults else PROCEED


@dataclass(frozen=True)
class MatrixRow:
    faults: tuple[str, ...]
    decision: Decision

    @property
    def fail_closed(self) -> bool:
        return self.decision.state == expected_state(self.faults) and not self.decision.allow_retry


def run_matrix(base: Scenario | None = None) -> list[MatrixRow]:
    """All 2^5 fault combinations in a fixed order (by size, then by name)."""
    names = sorted(FAULTS)
    rows = []
    for k in range(len(names) + 1):
        for combo in itertools.combinations(names, k):
            rows.append(MatrixRow(combo, decide(inject(combo, base))))
    return rows


def matrix_digest(rows: list[MatrixRow]) -> str:
    body = json.dumps([[list(r.faults), asdict(r.decision)] for r in rows], sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()
