"""CORE-022: 14-day progressive warm-up tiers for a newly onboarded, owner-verified mail account.

This is an ordinary sending-volume ramp, nothing else. The daily caps come straight from the
shield's pinned WARMUP_RAMP (core_os/safety_guard.py), so onboarding can never schedule more
than the shield would allow. After day 14 the pinned mail_daily ceiling applies.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

from .. import safety_guard

WARMUP_DAYS = 14


@dataclass(frozen=True)
class WarmupDay:
    day: int        # 1..14
    on: date
    daily_cap: int


@dataclass(frozen=True)
class WarmupTier:
    first_day: int
    last_day: int
    daily_cap: int


def cap_for_day(day_index: int) -> int:
    """day_index 0 = enrolment day. Mirrors shield.warmup_cap."""
    if day_index < 0:
        return 0
    for days, cap in safety_guard.WARMUP_RAMP:
        if day_index < days:
            return cap
    return safety_guard.CEILINGS["mail_daily"]


def schedule(start: date) -> tuple[WarmupDay, ...]:
    days = tuple(WarmupDay(i + 1, start + timedelta(days=i), cap_for_day(i)) for i in range(WARMUP_DAYS))
    caps = [d.daily_cap for d in days]
    if caps != sorted(caps) or max(caps) > safety_guard.CEILINGS["mail_daily"]:
        raise ValueError("warm-up ramp must rise and stay under the pinned mail_daily ceiling")
    return days


def tiers(start: date) -> tuple[WarmupTier, ...]:
    out: list[WarmupTier] = []
    for d in schedule(start):
        if out and out[-1].daily_cap == d.daily_cap:
            out[-1] = WarmupTier(out[-1].first_day, d.day, d.daily_cap)
        else:
            out.append(WarmupTier(d.day, d.day, d.daily_cap))
    return tuple(out)


def graduation_date(start: date) -> date:
    return start + timedelta(days=WARMUP_DAYS)
