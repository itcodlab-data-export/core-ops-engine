"""Zero-PII, numeric-only telemetry snapshot (shape for GET /api/v1/control/overview).

Only fixed enum codes and finite numbers leave this module. Counter names must match a
strict pattern and values must be numbers: a stray string (an address, a name, a token)
raises before anything is exported.
"""
from __future__ import annotations

import json
import math
import re
from typing import Mapping

from .cu_budget_guard import TIERS, BudgetState
from .eac_quota_guard import EACGuardState
from .idle_zero_poll import IdleReport

SCHEMA = "core_os.telemetry.v1"
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
ENUMS = frozenset(TIERS) | {"ALLOW", "HOLD", "BLOCK", "OK", "ALERT", "HARD_STOP"}


class TelemetryPIIError(ValueError):
    """A non-numeric or badly named field tried to enter the snapshot."""


def _num(name: str, value: object) -> float | int:
    if not NAME_RE.match(name):
        raise TelemetryPIIError("bad metric name")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise TelemetryPIIError("metric values must be finite numbers")
    return value


def _enum(value: str) -> str:
    if value not in ENUMS:
        raise TelemetryPIIError("unknown enum code")
    return value


def snapshot(neon: BudgetState, eac: EACGuardState, idle: IdleReport,
             counters: Mapping[str, float] | None = None, *, at_epoch_s: int) -> dict:
    out = {
        "schema": SCHEMA,
        "at_epoch_s": _num("at_epoch_s", at_epoch_s),
        "neon": {"tier": _enum(neon.tier), "verdict": _enum(neon.verdict),
                 "cu_pct": _num("cu_pct", round(neon.cu_ratio * 100, 3)),
                 "storage_pct": _num("storage_pct", round(neon.storage_ratio * 100, 3)),
                 "poll_factor": _num("poll_factor", neon.poll_factor)},
        "eac": {"verdict": _enum(eac.verdict), "quota_level": _enum(eac.quota_level),
                "remaining_pct": _num("remaining_pct", round(eac.remaining_ratio * 100, 3)),
                "lag_ms": _num("lag_ms", -1 if eac.lag_ms is None else eac.lag_ms)},
        "idle": {"ok": 1 if idle.ok else 0, "active_connections": _num("active_connections", idle.active_connections),
                 "activity_in_window": _num("activity_in_window", idle.activity_in_window),
                 "suspend_eligible": 1 if idle.suspend_eligible else 0},
        "counters": {k: _num(k, v) for k, v in sorted((counters or {}).items())},
    }
    return out


def to_json(snap: Mapping) -> str:
    return json.dumps(snap, sort_keys=True, separators=(",", ":"))
