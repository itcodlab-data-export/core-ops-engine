"""Neon Free-Tier budget circuit breaker: 100 CU-hours / month and 1 GB storage.

The tier follows the higher of the two usage ratios:
  NORMAL            < 75 %
  TIER_1_THROTTLE   75 % .. < 85 %   non-critical polling / batch frequency cut by 50 %
  TIER_2_CONSERVE   85 % .. < 95 %   non-essential background jobs paused, strict Claim-All-Then-Close
  TIER_3_HARD_STOP  >= 95 %, or any missing / NaN / negative figure: BLOCK every new dispatch
Warnings are fixed codes (no names, no ids, no text from data), so they are zero-PII by construction.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

NEON_FREE_CU_HOURS = 100.0
NEON_FREE_STORAGE_GB = 1.0
TIER_1_AT, TIER_2_AT, TIER_3_AT = 0.75, 0.85, 0.95

NORMAL = "NORMAL"
TIER_1 = "TIER_1_THROTTLE"
TIER_2 = "TIER_2_CONSERVE"
TIER_3 = "TIER_3_HARD_STOP"
TIERS = (NORMAL, TIER_1, TIER_2, TIER_3)


@dataclass(frozen=True)
class BudgetState:
    tier: str
    cu_ratio: float
    storage_ratio: float
    poll_factor: float          # multiply polling / batch frequency by this (0 = none)
    allow_background: bool      # non-essential background jobs
    allow_dispatch: bool        # new outbound dispatches
    strict_batching: bool       # Claim-All-Then-Close only, no follow-up claims in one run
    warning: str | None
    reason: str

    @property
    def verdict(self) -> str:
        return "ALLOW" if self.allow_dispatch else "BLOCK"


def _usable(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def _hard_stop(reason: str) -> BudgetState:
    return BudgetState(TIER_3, 1.0, 1.0, 0.0, False, False, True, "NEON_BUDGET_HARD_STOP", reason)


def evaluate(used_cu_hours: float | None, used_storage_gb: float | None, *,
             cu_budget: float = NEON_FREE_CU_HOURS,
             storage_budget: float = NEON_FREE_STORAGE_GB) -> BudgetState:
    if not (_usable(used_cu_hours) and _usable(used_storage_gb)):
        return _hard_stop("TELEMETRY_MISSING")
    if not (_usable(cu_budget) and _usable(storage_budget)) or cu_budget <= 0 or storage_budget <= 0:
        return _hard_stop("BUDGET_INVALID")
    cu, st = used_cu_hours / cu_budget, used_storage_gb / storage_budget
    worst = max(cu, st)
    if worst >= TIER_3_AT:
        return BudgetState(TIER_3, cu, st, 0.0, False, False, True, "NEON_BUDGET_HARD_STOP", "AT_OR_ABOVE_95")
    if worst >= TIER_2_AT:
        return BudgetState(TIER_2, cu, st, 0.5, False, True, True, "NEON_BUDGET_CONSERVE", "AT_OR_ABOVE_85")
    if worst >= TIER_1_AT:
        return BudgetState(TIER_1, cu, st, 0.5, True, True, False, "NEON_BUDGET_THROTTLE", "AT_OR_ABOVE_75")
    return BudgetState(NORMAL, cu, st, 1.0, True, True, False, None, "BELOW_75")


def throttled_interval_s(base_interval_s: float, state: BudgetState) -> float | None:
    """Polling interval under the current tier. None = do not poll at all."""
    if not _usable(base_interval_s) or base_interval_s <= 0 or state.poll_factor <= 0:
        return None
    return base_interval_s / state.poll_factor


def throttled_batch(batch_size: int, state: BudgetState) -> int:
    if not state.allow_dispatch or batch_size <= 0:
        return 0
    return batch_size if state.poll_factor >= 1 else max(1, int(batch_size * state.poll_factor))


def monthly_cu_hours(samples: Iterable[tuple[datetime, float]], now: datetime) -> float | None:
    """Rolling usage for the current billing month (Neon resets on the 1st, UTC).

    Each sample is (period_end, cu_hours used in that period). Any bad sample poisons the
    total (returns None -> TIER_3_HARD_STOP); samples from the future are rejected the same way.
    """
    total = 0.0
    for at, used in samples:
        if not isinstance(at, datetime) or not _usable(used) or at > now:
            return None
        if (at.year, at.month) == (now.year, now.month):
            total += float(used)
    return total
