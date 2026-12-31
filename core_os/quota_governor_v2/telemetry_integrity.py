"""Telemetry integrity guard for the quota governor (Neon CU, EAC, rate-limit snapshots).

A snapshot is trusted only if it is complete, fresh, from a known source and its SHA-256 checksum
matches its body. Missing, stale, future-dated, corrupted or nonsensical telemetry -> HARD_STOP.
Levels follow the 75 / 85 / 95 % governor; SOFT_STOP and HARD_STOP allow zero claims.
Snapshots are built by the caller (simulated in tests); this module never fetches anything.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Mapping

from core_os.cu_guard import HARD_STOP_AT, SOFT_STOP_AT, THROTTLE_AT

FIELDS = {"neon_cu": ("used_cu_hours", "budget_cu_hours"),
          "eac": ("used_requests", "budget_requests"),
          "rate_limit": ("used", "limit")}
MAX_AGE_MS = {"neon_cu": 900_000, "eac": 300_000, "rate_limit": 120_000}
FUTURE_TOLERANCE_MS = 2_000
LEVELS = ("NORMAL", "THROTTLE", "SOFT_STOP", "HARD_STOP")


@dataclass(frozen=True)
class Snapshot:
    source: str
    captured_at_ms: int
    payload: dict
    checksum: str


@dataclass(frozen=True)
class GuardDecision:
    level: str
    claim_limit: int
    allow_new_claims: bool
    allow_inbound: bool
    ratio: float
    reasons: tuple[str, ...]


def body_checksum(source: str, captured_at_ms: int, payload: Mapping) -> str:
    body = json.dumps({"source": source, "captured_at_ms": captured_at_ms, "payload": dict(payload)},
                      sort_keys=True, separators=(",", ":"), allow_nan=True)
    return hashlib.sha256(body.encode()).hexdigest()


def seal(source: str, captured_at_ms: int, payload: Mapping) -> Snapshot:
    return Snapshot(source, captured_at_ms, dict(payload), body_checksum(source, captured_at_ms, payload))


def _number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def check(snap: Snapshot | None, now_ms: int, expect: str | None = None) -> str | None:
    """Return None if the snapshot can be trusted, else the fail-closed reason."""
    if snap is None:
        return "MISSING"
    if snap.source not in FIELDS or (expect is not None and snap.source != expect):
        return "UNKNOWN_SOURCE"
    if type(snap.captured_at_ms) is not int or snap.captured_at_ms < 0 or not isinstance(snap.payload, dict):
        return "MALFORMED"
    if snap.captured_at_ms > now_ms + FUTURE_TOLERANCE_MS:
        return "FUTURE_SNAPSHOT"
    if now_ms - snap.captured_at_ms > MAX_AGE_MS[snap.source]:
        return "STALE"
    try:
        digest = body_checksum(snap.source, snap.captured_at_ms, snap.payload)
    except (TypeError, ValueError):
        return "MALFORMED"
    if not isinstance(snap.checksum, str) or snap.checksum != digest:
        return "CHECKSUM_MISMATCH"
    used_key, budget_key = FIELDS[snap.source]
    if used_key not in snap.payload or budget_key not in snap.payload:
        return "INCOMPLETE"
    used, budget = snap.payload[used_key], snap.payload[budget_key]
    if not (_number(used) and _number(budget)) or used < 0 or budget <= 0:
        return "INVALID_VALUE"
    return None


def level_for(ratio: float) -> str:
    if not _number(ratio) or ratio < 0 or ratio >= HARD_STOP_AT:
        return "HARD_STOP"
    if ratio >= SOFT_STOP_AT:
        return "SOFT_STOP"
    return "THROTTLE" if ratio >= THROTTLE_AT else "NORMAL"


def _decision(level: str, batch: int, ratio: float, reasons: tuple[str, ...]) -> GuardDecision:
    limit = {"NORMAL": batch, "THROTTLE": max(1, batch // 2) if batch else 0}.get(level, 0)
    return GuardDecision(level, limit, limit > 0, level != "HARD_STOP", ratio, reasons)


def guard(snapshots: Mapping[str, Snapshot | None], now_ms: int, batch_size: int) -> GuardDecision:
    """Worst level across all required sources; any untrusted snapshot forces HARD_STOP."""
    if type(batch_size) is not int or batch_size < 0 or type(now_ms) is not int:
        return _decision("HARD_STOP", 0, 1.0, ("INVALID_REQUEST",))
    problems = []
    for source in sorted(FIELDS):
        reason = check(snapshots.get(source), now_ms, expect=source)
        if reason:
            problems.append(f"{source}:{reason}")
    extra = sorted(set(snapshots) - set(FIELDS))
    problems += [f"{name}:UNEXPECTED_SOURCE" for name in extra]
    if problems:
        return _decision("HARD_STOP", 0, 1.0, tuple(problems))
    worst, worst_ratio, reasons = "NORMAL", 0.0, []
    for source in sorted(FIELDS):
        snap = snapshots[source]
        used_key, budget_key = FIELDS[source]
        ratio = snap.payload[used_key] / snap.payload[budget_key]
        level = level_for(ratio)
        if level != "NORMAL":
            reasons.append(f"{source}:{level}")
        if LEVELS.index(level) > LEVELS.index(worst) or (level == worst and ratio > worst_ratio):
            worst, worst_ratio = level, ratio
    return _decision(worst, batch_size, worst_ratio, tuple(reasons))
