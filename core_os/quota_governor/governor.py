"""Adaptive quota governor.

Level = worst of: CU guard (core_os.cu_guard), EAC daily budget, month-end projection.
- NORMAL / THROTTLE / SOFT_STOP / HARD_STOP at 75 / 85 / 95 % (same thresholds as cu_guard).
- Adaptive: an EWMA burn rate projects month-end CU use; a projected overrun throttles
  early and scales the claim batch so the 95 % line is not crossed by month end.
- Escalation is immediate; de-escalation needs the ratio below the level line minus a
  hysteresis margin, so the level does not flap.
- Invalid telemetry -> HARD_STOP at once, and HARD_STOP holds for `recover_samples`
  valid samples afterwards (fail closed, slow to trust again).
"""
from __future__ import annotations

from dataclasses import dataclass

from .. import cu_guard
from .telemetry import Sample, validate

LEVELS = ("NORMAL", "THROTTLE", "SOFT_STOP", "HARD_STOP")
LINES = (cu_guard.THROTTLE_AT, cu_guard.SOFT_STOP_AT, cu_guard.HARD_STOP_AT)
EAC_FREE_DAILY_REQUESTS = 100_000
MONTH_HOURS = 720


def level_for(ratio: float) -> int:
    return sum(ratio >= line for line in LINES)


@dataclass(frozen=True)
class Decision:
    level: str
    reason: str
    cu_ratio: float
    eac_ratio: float
    projected_ratio: float
    claim_limit: int
    allow_new_claims: bool
    allow_inbound: bool


class AdaptiveGovernor:
    def __init__(self, batch_size: int, *, cu_budget: float = cu_guard.NEON_FREE_CU_HOURS,
                 eac_budget: float = EAC_FREE_DAILY_REQUESTS, month_hours: int = MONTH_HOURS,
                 hysteresis: float = 0.02, recover_samples: int = 3, alpha: float = 0.3,
                 adaptive: bool = True) -> None:
        self.batch, self.cu_budget, self.eac_budget = batch_size, cu_budget, eac_budget
        self.month_hours, self.hysteresis, self.recover_samples = month_hours, hysteresis, recover_samples
        self.alpha, self.adaptive = alpha, adaptive
        self._prev: Sample | None = None
        self._burn: float | None = None
        self._level = 0
        self._recovering = 0
        self._last: tuple[int, int] | None = None   # (month, hour) of the last sample seen

    def _hold(self, reason: str, cu: float = 1.0, eac: float = 1.0) -> Decision:
        self._level = 3
        return Decision("HARD_STOP", reason, cu, eac, max(cu, 1.0), 0, False, False)

    def observe(self, s: Sample) -> Decision:
        last_hour = self._last[1] if self._last and self._last[0] == s.month else None
        bad = validate(s, self._prev, last_hour=last_hour)
        if self._last is None or (s.month, s.hour) > self._last:
            self._last = (s.month, s.hour)
        if bad:
            self._recovering = self.recover_samples
            return self._hold(f"TELEMETRY:{bad}")
        if self._prev is not None and s.month == self._prev.month:
            rate = (s.cu_used - self._prev.cu_used) / max(s.hour - self._prev.hour, 1)  # type: ignore[operator]
            self._burn = rate if self._burn is None else self.alpha * rate + (1 - self.alpha) * self._burn
        elif self._prev is not None:
            self._burn = None                       # new billing month
        self._prev = s
        guard = cu_guard.evaluate(s.cu_used, self.batch, self.cu_budget)
        cu_ratio, eac_ratio = guard.ratio, s.eac_used / self.eac_budget  # type: ignore[operator]
        remaining = max(self.month_hours - s.hour, 0)
        projected = cu_ratio + ((self._burn or 0.0) * remaining) / self.cu_budget
        if self._recovering:
            self._recovering -= 1
            return self._hold("RECOVERING", cu_ratio, eac_ratio)
        raw = max(LEVELS.index(guard.level), level_for(eac_ratio))
        reason = "CU" if LEVELS.index(guard.level) >= level_for(eac_ratio) else "EAC"
        if self.adaptive and raw == 0 and projected >= cu_guard.HARD_STOP_AT:
            raw, reason = 1, "PROJECTED_OVERRUN"
        if raw >= self._level:
            self._level = raw
        else:
            self._level = max(raw, min(self._level, level_for(max(cu_ratio, eac_ratio) + self.hysteresis)))
            reason = "HYSTERESIS" if self._level > raw else reason
        return self._decide(reason if self._level else "OK", cu_ratio, eac_ratio, projected)

    def _decide(self, reason: str, cu: float, eac: float, projected: float) -> Decision:
        level = LEVELS[self._level]
        if level in ("SOFT_STOP", "HARD_STOP"):
            return Decision(level, reason, cu, eac, projected, 0, False, level == "SOFT_STOP")
        limit = self.batch
        if level == "THROTTLE":
            limit = max(1, self.batch // 2) if self.batch else 0
            if self.adaptive and projected > cu:
                room = (cu_guard.HARD_STOP_AT - cu) / (projected - cu)
                limit = max(1, min(limit, int(self.batch * max(room, 0.0)))) if self.batch else 0
        return Decision(level, reason, cu, eac, projected, limit, limit > 0, True)
