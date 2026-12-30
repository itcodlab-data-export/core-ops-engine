"""Neon Free compute guard: 75 / 85 / 95 % of the monthly CU-hour budget.

NORMAL     < 75 %  full claim batches
THROTTLE  >= 75 %  claim batch halved
SOFT_STOP >= 85 %  no new claims; inbound + reconciliation only
HARD_STOP >= 95 %  everything HOLD (fail closed)
Unknown / negative / NaN usage is treated as HARD_STOP.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

NEON_FREE_CU_HOURS = 100.0
THROTTLE_AT = 0.75
SOFT_STOP_AT = 0.85
HARD_STOP_AT = 0.95


@dataclass(frozen=True)
class CUState:
    level: str
    ratio: float
    claim_limit: int
    allow_new_claims: bool
    allow_inbound: bool


def evaluate(used_cu_hours: float | None, batch_size: int,
             budget_cu_hours: float = NEON_FREE_CU_HOURS) -> CUState:
    if (used_cu_hours is None or budget_cu_hours <= 0 or batch_size < 0
            or not math.isfinite(used_cu_hours) or used_cu_hours < 0):
        return CUState("HARD_STOP", 1.0, 0, False, False)
    ratio = used_cu_hours / budget_cu_hours
    if ratio >= HARD_STOP_AT:
        return CUState("HARD_STOP", ratio, 0, False, False)
    if ratio >= SOFT_STOP_AT:
        return CUState("SOFT_STOP", ratio, 0, False, True)
    if ratio >= THROTTLE_AT:
        return CUState("THROTTLE", ratio, max(1, batch_size // 2) if batch_size else 0, True, True)
    return CUState("NORMAL", ratio, batch_size, True, True)
