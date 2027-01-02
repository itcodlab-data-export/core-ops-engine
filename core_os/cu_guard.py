"""Neon Free compute guard: 75 / 85 / 95 % of the monthly CU-hour budget.

NORMAL     < 75 %  full claim batches
THROTTLE  >= 75 %  claim batch halved
SOFT_STOP >= 85 %  no new claims; inbound + reconciliation only
HARD_STOP >= 95 %  everything HOLD (fail closed)
Unknown / negative / NaN usage, budget or batch size is treated as HARD_STOP.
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


def _usable(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def evaluate(used_cu_hours: float | None, batch_size: int,
             budget_cu_hours: float = NEON_FREE_CU_HOURS) -> CUState:
    # NaN compares false with everything, so a NaN budget or batch must be refused by name, not by a comparison.
    if (not _usable(used_cu_hours) or not _usable(budget_cu_hours) or budget_cu_hours == 0
            or not isinstance(batch_size, int) or not _usable(batch_size)):
        return CUState("HARD_STOP", 1.0, 0, False, False)
    ratio = used_cu_hours / budget_cu_hours
    if ratio >= HARD_STOP_AT:
        return CUState("HARD_STOP", ratio, 0, False, False)
    if ratio >= SOFT_STOP_AT:
        return CUState("SOFT_STOP", ratio, 0, False, True)
    if ratio >= THROTTLE_AT:
        return CUState("THROTTLE", ratio, max(1, batch_size // 2) if batch_size else 0, True, True)
    return CUState("NORMAL", ratio, batch_size, True, True)


# ---------------- schedule ceiling (Neon Free) ----------------
# 0.25 CU is the smallest compute; it suspends after 5 idle minutes. A schedule is checked before it is enabled:
# its projected month must stay under the budget, or it is a HARD_BLOCK and must not run.
MIN_CU, SUSPEND_AFTER_S, MONTH_DAYS = 0.25, 300.0, 31


@dataclass(frozen=True)
class ScheduleVerdict:
    verdict: str                  # PASS | HARD_BLOCK
    projected_cu_hours: float
    budget_cu_hours: float


def projected_monthly_cu_hours(interval_s: float, busy_s: float, *, from_hour: float = 0, to_hour: float = 24,
                               cu: float = MIN_CU) -> float:
    """Each run wakes the compute, works busy_s, and the compute stays up until 5 idle minutes have passed."""
    if not (0 < interval_s < math.inf and busy_s >= 0 and 0 <= from_hour < to_hour <= 24 and cu > 0):
        return math.inf  # an invalid schedule never fits
    day = [from_hour * 3600 + k * interval_s for k in range(math.ceil((to_hour - from_hour) * 3600 / interval_s))]
    active, up_until = 0.0, -math.inf
    for at in (d * 86_400 + s for d in range(MONTH_DAYS) for s in day):
        end = at + busy_s + SUSPEND_AFTER_S
        active += end - max(at, up_until) if end > up_until else 0.0
        up_until = max(up_until, end)
    return round(active / 3600 * cu, 1)


def check_schedule(interval_s: float, busy_s: float, *, budget_cu_hours: float = NEON_FREE_CU_HOURS,
                   **window: float) -> ScheduleVerdict:
    used = projected_monthly_cu_hours(interval_s, busy_s, **window)
    fits = _usable(budget_cu_hours) and used < budget_cu_hours
    return ScheduleVerdict("PASS" if fits else "HARD_BLOCK", used, budget_cu_hours)
