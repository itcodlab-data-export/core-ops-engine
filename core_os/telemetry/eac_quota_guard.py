"""EAC (Cloudflare Workers Free + SQLite Durable Object) quota and watermark guard.

Quota (daily requests, resets 00:00 UTC):
  OK         remaining >= 5 %
  ALERT      remaining <  5 %   zero-PII alert, dispatches still allowed
  HARD_STOP  remaining <= 1 %   reserve kept for /sync and kill-switch traffic; no new dispatches
Watermark: the EAC copy of Neon state is only trusted while it is fresh.
  HOLD if the watermark is missing, NaN, ahead of the clock by more than the skew allowance,
  or older than max_lag_ms. Missing quota figures are a HARD_STOP (fail closed).
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from ..eac import DEFAULT_MAX_LAG_MS

WORKERS_FREE_DAILY_REQUESTS = 100_000
ALERT_REMAINING = 0.05
HARD_STOP_REMAINING = 0.01
MAX_FUTURE_SKEW_MS = 5_000

OK, ALERT, HARD_STOP = "OK", "ALERT", "HARD_STOP"


@dataclass(frozen=True)
class EACGuardState:
    verdict: str            # ALLOW | HOLD | BLOCK
    quota_level: str        # OK | ALERT | HARD_STOP
    remaining_ratio: float
    lag_ms: float | None
    reason: str
    alert: str | None


def _num(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def quota_level(requests_today: int | None, daily_limit: int = WORKERS_FREE_DAILY_REQUESTS) -> tuple[str, float]:
    if not (_num(requests_today) and _num(daily_limit)) or requests_today < 0 or daily_limit <= 0:
        return HARD_STOP, 0.0
    remaining = max(0.0, (daily_limit - requests_today) / daily_limit)
    if remaining <= HARD_STOP_REMAINING:
        return HARD_STOP, remaining
    if remaining < ALERT_REMAINING:
        return ALERT, remaining
    return OK, remaining


def watermark_lag(now_ms: int | None, watermark_ms: int | None,
                  max_lag_ms: int = DEFAULT_MAX_LAG_MS) -> tuple[str, float | None, str]:
    if not (_num(now_ms) and _num(watermark_ms)) or not _num(max_lag_ms) or max_lag_ms <= 0:
        return "HOLD", None, "WATERMARK_MISSING"
    lag = now_ms - watermark_ms
    if lag < -MAX_FUTURE_SKEW_MS:
        return "HOLD", lag, "WATERMARK_IN_FUTURE"
    if lag > max_lag_ms:
        return "HOLD", lag, "WATERMARK_STALE"
    return "ALLOW", max(0.0, float(lag)), "WATERMARK_FRESH"


def evaluate(requests_today: int | None, now_ms: int | None, watermark_ms: int | None, *,
             daily_limit: int = WORKERS_FREE_DAILY_REQUESTS,
             max_lag_ms: int = DEFAULT_MAX_LAG_MS) -> EACGuardState:
    level, remaining = quota_level(requests_today, daily_limit)
    wm_verdict, lag, wm_reason = watermark_lag(now_ms, watermark_ms, max_lag_ms)
    alert = {OK: None, ALERT: "EAC_QUOTA_LOW", HARD_STOP: "EAC_QUOTA_HARD_STOP"}[level]
    if level == HARD_STOP:
        return EACGuardState("BLOCK", level, remaining, lag, "QUOTA_HARD_STOP", alert)
    if wm_verdict != "ALLOW":
        return EACGuardState("HOLD", level, remaining, lag, wm_reason, alert)
    return EACGuardState("ALLOW", level, remaining, lag, wm_reason, alert)
