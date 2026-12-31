"""Neon Free schedule ceiling: hourly fits, a 10-minute schedule around the clock is a HARD_BLOCK."""
from __future__ import annotations

import pytest

from core_os import cu_guard

from .harness import every, monthly_cu_hours


def test_hourly_schedule_passes_at_15_6_cu_hours():
    v = cu_guard.check_schedule(3600, 2)
    assert (v.verdict, v.projected_cu_hours) == ("PASS", 15.6)


def test_ten_minute_schedule_around_the_clock_is_a_hard_block_at_111_6():
    v = cu_guard.check_schedule(600, 60)
    assert (v.verdict, v.projected_cu_hours) == ("HARD_BLOCK", 111.6) and v.projected_cu_hours > v.budget_cu_hours


def test_ten_minutes_in_working_hours_only_passes():
    assert cu_guard.check_schedule(600, 60, from_hour=9, to_hour=17).verdict == "PASS"


@pytest.mark.parametrize("interval,busy", [(3600, 2), (1800, 60), (600, 60), (60, 1), (7200, 120)])
def test_core_projection_matches_the_bench_model(interval, busy):
    assert cu_guard.projected_monthly_cu_hours(interval, busy) == pytest.approx(monthly_cu_hours(every(interval), busy), abs=0.05)


@pytest.mark.parametrize("bad", [(0, 1), (-60, 1), (3600, -1), (float("nan"), 1)])
def test_invalid_schedules_never_fit(bad):
    assert cu_guard.check_schedule(*bad).verdict == "HARD_BLOCK"
