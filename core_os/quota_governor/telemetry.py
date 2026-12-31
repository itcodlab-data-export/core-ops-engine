"""Telemetry samples and their validation. Any doubt about a sample = invalid = fail closed."""
from __future__ import annotations

import math
from dataclasses import dataclass

HOURS_PER_DAY = 24


@dataclass(frozen=True)
class Sample:
    month: int                 # billing month counter (CU usage resets when it changes)
    hour: int                  # hours since the start of the month
    cu_used: float | None      # Neon CU-hours used this month
    eac_used: float | None     # EAC requests used today (resets every 24 h)

    @property
    def day(self) -> int:
        return self.hour // HOURS_PER_DAY


def _bad_number(v: object) -> str | None:
    if v is None:
        return "MISSING"
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return "NOT_A_NUMBER"
    if not math.isfinite(v):
        return "NAN_OR_INF"
    if v < 0:
        return "NEGATIVE"
    return None


def validate(s: Sample, prev: Sample | None, *, last_hour: int | None = None, max_gap_h: int = 2) -> str | None:
    """Return None for a usable sample, else the reason it must be treated as HARD_STOP.

    `prev` is the last valid sample (monotonic checks); `last_hour` is the hour of the last
    sample seen at all, so a run of bad samples is not mistaken for a telemetry gap.
    """
    for label, v in (("CU", s.cu_used), ("EAC", s.eac_used)):
        bad = _bad_number(v)
        if bad:
            return f"{label}_{bad}"
    if prev is None:
        return None
    if s.month < prev.month or (s.month == prev.month and s.hour < prev.hour):
        return "TIME_BACKWARDS"
    if s.month == prev.month:
        if s.hour - (prev.hour if last_hour is None else max(last_hour, prev.hour)) > max_gap_h:
            return "STALE_GAP"
        if s.cu_used < prev.cu_used:          # type: ignore[operator]
            return "CU_NON_MONOTONIC"
        if s.day == prev.day and s.eac_used < prev.eac_used:   # type: ignore[operator]
            return "EAC_NON_MONOTONIC"
    return None
