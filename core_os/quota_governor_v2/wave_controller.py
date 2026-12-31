"""Simulated multi-month rollout controller: 2 % -> 5 % -> 15 % -> 50 % waves.

A wave is promoted only after a 48 h clean window (every hourly observation NORMAL and under the
error threshold, no telemetry gap). THROTTLE, a gap or an out-of-order sample resets the window.
SOFT_STOP or an error breach rolls back one wave; HARD_STOP or invalid data rolls back to the first.
Every transition is a hash-chained audit entry, so a trace can be re-verified and tamper-checked.
Pure simulation on a virtual clock: nothing here reads a real clock or calls a provider.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import asdict, dataclass

from core_os.safety_guard import WAVES

HOUR_MS = 3_600_000
CLEAN_WINDOW_MS = 48 * HOUR_MS
MAX_GAP_MS = 2 * HOUR_MS
ERROR_BREACH = 0.02
GENESIS = "0" * 64
VALID_LEVELS = {"NORMAL", "THROTTLE", "SOFT_STOP", "HARD_STOP"}


@dataclass(frozen=True)
class Observation:
    ts_ms: int
    level: str = "NORMAL"
    error_rate: float = 0.0


@dataclass(frozen=True)
class AuditEntry:
    ts_ms: int
    event: str
    from_pct: int
    to_pct: int
    reason: str
    prev_hash: str
    hash: str


def _hash(prev: str, ts_ms: int, event: str, from_pct: int, to_pct: int, reason: str) -> str:
    body = json.dumps([prev, ts_ms, event, from_pct, to_pct, reason], separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


class WaveController:
    def __init__(self, start_ms: int = 0) -> None:
        self.index = 0
        self.clean_since = start_ms
        self.last_ts = start_ms
        self.trace: list[AuditEntry] = []
        self._log(start_ms, "START", 0, WAVES[0], "rollout begins at the first wave")

    @property
    def pct(self) -> int:
        return WAVES[self.index]

    def _log(self, ts: int, event: str, frm: int, to: int, reason: str) -> AuditEntry:
        prev = self.trace[-1].hash if self.trace else GENESIS
        entry = AuditEntry(ts, event, frm, to, reason, prev, _hash(prev, ts, event, frm, to, reason))
        self.trace.append(entry)
        return entry

    def _move(self, ts: int, new_index: int, event: str, reason: str) -> AuditEntry:
        frm = self.pct
        self.index, self.clean_since = new_index, ts
        return self._log(ts, event, frm, self.pct, reason)

    def observe(self, obs: Observation) -> AuditEntry | None:
        ts, rate = obs.ts_ms, obs.error_rate
        valid = (type(ts) is int and obs.level in VALID_LEVELS and isinstance(rate, (int, float))
                 and not isinstance(rate, bool) and math.isfinite(rate) and 0 <= rate <= 1)
        if not valid:
            return self._move(max(self.last_ts, ts if type(ts) is int else 0), 0, "ROLLBACK", "INVALID_TELEMETRY")
        if ts <= self.last_ts:
            self.clean_since = self.last_ts
            return self._log(self.last_ts, "WINDOW_RESET", self.pct, self.pct, "OUT_OF_ORDER")
        gap = ts - self.last_ts > MAX_GAP_MS
        self.last_ts = ts
        if obs.level == "HARD_STOP":
            return self._move(ts, 0, "ROLLBACK", "HARD_STOP")
        if obs.level == "SOFT_STOP" or rate > ERROR_BREACH:
            reason = "SOFT_STOP" if obs.level == "SOFT_STOP" else "ERROR_BREACH"
            return self._move(ts, max(0, self.index - 1), "ROLLBACK", reason)
        if gap or obs.level == "THROTTLE":
            self.clean_since = ts
            return self._log(ts, "WINDOW_RESET", self.pct, self.pct, "TELEMETRY_GAP" if gap else "THROTTLE")
        if ts - self.clean_since >= CLEAN_WINDOW_MS and self.index < len(WAVES) - 1:
            return self._move(ts, self.index + 1, "PROMOTE", "48h clean window")
        return None


def simulate(months: int = 6, seed: int = 0, events: dict[int, str] | None = None,
             gaps: set[int] = frozenset(), start_ms: int = 0) -> WaveController:
    """Hourly virtual ticks over `months` x 30 days. `events` maps hour -> level or 'ERROR'."""
    rng = random.Random(seed)
    ctl = WaveController(start_ms)
    events = events or {}
    for hour in range(1, months * 30 * 24 + 1):
        if hour in gaps:
            continue
        mark = events.get(hour, "NORMAL")
        rate = 0.5 if mark == "ERROR" else round(rng.random() * 0.01, 6)
        ctl.observe(Observation(start_ms + hour * HOUR_MS, "NORMAL" if mark == "ERROR" else mark, rate))
    return ctl


def verify_audit(trace: list[AuditEntry]) -> list[str]:
    """Re-check the hash chain and every transition. Empty list = trace is intact."""
    problems, prev, last_ts = [], GENESIS, None
    if not trace or trace[0].event != "START" or trace[0].to_pct != WAVES[0]:
        problems.append("missing START entry")
    for n, e in enumerate(trace):
        if e.prev_hash != prev or e.hash != _hash(prev, e.ts_ms, e.event, e.from_pct, e.to_pct, e.reason):
            problems.append(f"entry {n}: hash chain broken")
        if last_ts is not None and e.ts_ms < last_ts:
            problems.append(f"entry {n}: time went back")
        frm = WAVES.index(e.from_pct) if e.from_pct in WAVES else None
        to = WAVES.index(e.to_pct) if e.to_pct in WAVES else None
        if e.event == "PROMOTE" and (frm is None or to != frm + 1):
            problems.append(f"entry {n}: promotion skipped a wave")
        if e.event == "ROLLBACK" and (to is None or (frm is not None and to > frm)):
            problems.append(f"entry {n}: rollback went up")
        prev, last_ts = e.hash, e.ts_ms
    return problems


def trace_json(trace: list[AuditEntry]) -> str:
    return json.dumps([asdict(e) for e in trace], sort_keys=True)
