"""Neon Free CU-hour / storage circuit breaker: every tier boundary, fail closed on bad data."""
import math
from datetime import datetime, timezone

import pytest

from core_os.telemetry import cu_budget_guard as cu


@pytest.mark.parametrize("pct,tier", [(0.0, cu.NORMAL), (74.9, cu.NORMAL), (75.0, cu.TIER_1), (84.9, cu.TIER_1),
                                      (85.0, cu.TIER_2), (94.9, cu.TIER_2), (95.0, cu.TIER_3), (100.0, cu.TIER_3),
                                      (250.0, cu.TIER_3)])
def test_cu_tier_boundaries(pct, tier):
    assert cu.evaluate(pct, 0.1).tier == tier


@pytest.mark.parametrize("bad", [None, math.nan, math.inf, -math.inf, -0.01, True, "75"])
def test_missing_or_bad_cu_is_hard_stop(bad):
    s = cu.evaluate(bad, 0.1)
    assert (s.tier, s.verdict, s.reason, s.allow_dispatch, s.allow_background) == (
        cu.TIER_3, "BLOCK", "TELEMETRY_MISSING", False, False)


@pytest.mark.parametrize("bad", [None, math.nan, -1.0])
def test_missing_storage_is_hard_stop(bad):
    assert cu.evaluate(10.0, bad).tier == cu.TIER_3


@pytest.mark.parametrize("gb,tier", [(0.749, cu.NORMAL), (0.75, cu.TIER_1), (0.85, cu.TIER_2), (0.95, cu.TIER_3)])
def test_storage_drives_tier_too(gb, tier):
    assert cu.evaluate(1.0, gb).tier == tier


@pytest.mark.parametrize("budget", [0, -5, math.nan, None])
def test_invalid_budget_is_hard_stop(budget):
    s = cu.evaluate(1.0, 0.1, cu_budget=budget)
    assert s.tier == cu.TIER_3 and s.reason in ("BUDGET_INVALID", "TELEMETRY_MISSING")


def test_tier_actions():
    n, t1, t2, t3 = (cu.evaluate(p, 0.1) for p in (10, 76, 86, 96))
    assert (n.poll_factor, n.allow_background, n.allow_dispatch, n.strict_batching, n.warning) == (
        1.0, True, True, False, None)
    assert (t1.poll_factor, t1.allow_background, t1.allow_dispatch, t1.warning) == (
        0.5, True, True, "NEON_BUDGET_THROTTLE")
    assert (t2.allow_background, t2.allow_dispatch, t2.strict_batching, t2.warning) == (
        False, True, True, "NEON_BUDGET_CONSERVE")
    assert (t3.allow_dispatch, t3.verdict, t3.warning) == (False, "BLOCK", "NEON_BUDGET_HARD_STOP")


def test_throttled_interval_and_batch():
    assert cu.throttled_interval_s(60, cu.evaluate(10, 0.1)) == 60
    assert cu.throttled_interval_s(60, cu.evaluate(80, 0.1)) == 120        # frequency cut by 50 %
    assert cu.throttled_interval_s(60, cu.evaluate(99, 0.1)) is None       # no polling at all
    assert cu.throttled_interval_s(math.nan, cu.evaluate(10, 0.1)) is None
    assert [cu.throttled_batch(10, cu.evaluate(p, 0.1)) for p in (10, 80, 90, 99)] == [10, 5, 5, 0]
    assert cu.throttled_batch(1, cu.evaluate(80, 0.1)) == 1 and cu.throttled_batch(0, cu.evaluate(1, 0.1)) == 0


def test_monthly_rolling_usage():
    now = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)
    samples = [(datetime(2026, 11, 30, tzinfo=timezone.utc), 90.0),       # last month: ignored
               (datetime(2026, 12, 1, tzinfo=timezone.utc), 40.0),
               (datetime(2026, 12, 29, tzinfo=timezone.utc), 36.0)]
    used = cu.monthly_cu_hours(samples, now)
    assert used == 76.0 and cu.evaluate(used, 0.1).tier == cu.TIER_1


@pytest.mark.parametrize("bad", [math.nan, -1.0, None])
def test_monthly_bad_sample_poisons_total(bad):
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    used = cu.monthly_cu_hours([(datetime(2026, 12, 2, tzinfo=timezone.utc), 1.0),
                                (datetime(2026, 12, 3, tzinfo=timezone.utc), bad)], now)
    assert used is None and cu.evaluate(used, 0.1).tier == cu.TIER_3


def test_monthly_future_sample_rejected():
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    assert cu.monthly_cu_hours([(datetime(2026, 12, 31, tzinfo=timezone.utc), 1.0)], now) is None
