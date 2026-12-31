"""Adaptive quota governor: 75 / 85 / 95 % lines, EAC budget, projection, hysteresis, fail closed."""
import math
import random

import pytest

from core_os import cu_guard
from core_os.quota_governor.governor import AdaptiveGovernor
from core_os.quota_governor.telemetry import Sample, validate


def gov(**kw):
    return AdaptiveGovernor(20, adaptive=kw.pop("adaptive", False), **kw)


@pytest.mark.parametrize("used,level,limit", [(0, "NORMAL", 20), (74.99, "NORMAL", 20), (75, "THROTTLE", 10),
                                              (84.99, "THROTTLE", 10), (85, "SOFT_STOP", 0),
                                              (94.99, "SOFT_STOP", 0), (95, "HARD_STOP", 0), (130, "HARD_STOP", 0)])
def test_cu_lines(used, level, limit):
    d = gov().observe(Sample(0, 10, used, 0))
    assert (d.level, d.claim_limit) == (level, limit)
    assert d.allow_inbound == (level != "HARD_STOP")
    assert d.allow_new_claims == (limit > 0)


def test_matches_main_cu_guard_on_a_grid():
    rng = random.Random(3)
    for _ in range(300):
        used = rng.uniform(0, 110)
        assert gov().observe(Sample(0, 1, used, 0)).level == cu_guard.evaluate(used, 20).level


@pytest.mark.parametrize("eac,level", [(74_000, "NORMAL"), (75_000, "THROTTLE"), (85_000, "SOFT_STOP"),
                                       (95_000, "HARD_STOP")])
def test_eac_budget_lines(eac, level):
    d = gov().observe(Sample(0, 3, 1.0, eac))
    assert d.level == level and (d.reason == "EAC" or level == "NORMAL")


@pytest.mark.parametrize("bad", [math.nan, math.inf, -0.1, None, True, "12"])
def test_bad_cu_value_is_hard_stop(bad):
    d = gov().observe(Sample(0, 1, bad, 0))
    assert d.level == "HARD_STOP" and d.claim_limit == 0 and not d.allow_inbound
    assert d.reason.startswith("TELEMETRY:CU_")


@pytest.mark.parametrize("bad", [math.nan, None, -5])
def test_bad_eac_value_is_hard_stop(bad):
    assert gov().observe(Sample(0, 1, 1.0, bad)).reason.startswith("TELEMETRY:EAC_")


def test_validate_order_rules():
    p = Sample(0, 10, 5.0, 100)
    assert validate(Sample(0, 9, 5.0, 100), p) == "TIME_BACKWARDS"
    assert validate(Sample(0, 13, 5.0, 100), p) == "STALE_GAP"
    assert validate(Sample(0, 11, 4.0, 100), p) == "CU_NON_MONOTONIC"
    assert validate(Sample(0, 11, 5.0, 50), p) == "EAC_NON_MONOTONIC"
    assert validate(Sample(0, 24, 5.0, 0), Sample(0, 23, 5.0, 900)) is None      # new day resets EAC
    assert validate(Sample(1, 0, 0.0, 0), Sample(0, 719, 99.0, 900)) is None     # new month resets CU
    assert validate(Sample(0, 13, 5.0, 100), p, last_hour=12) is None


def test_fail_closed_recovery_needs_three_good_samples():
    g = gov()
    assert g.observe(Sample(0, 0, 1.0, 0)).level == "NORMAL"
    assert g.observe(Sample(0, 1, math.nan, 0)).level == "HARD_STOP"
    reasons = [g.observe(Sample(0, h, 1.0, 0)).reason for h in (2, 3, 4, 5)]
    assert reasons == ["RECOVERING", "RECOVERING", "RECOVERING", "OK"]


def test_a_run_of_bad_samples_is_not_mistaken_for_a_gap():
    g = gov()
    g.observe(Sample(0, 0, 1.0, 0))
    for h in (1, 2, 3, 4):
        assert g.observe(Sample(0, h, None, 0)).level == "HARD_STOP"
    assert g.observe(Sample(0, 5, 1.0, 0)).reason == "RECOVERING"


def test_escalation_immediate_deescalation_needs_margin():
    g = gov()
    assert g.observe(Sample(0, 0, 86.0, 0)).level == "SOFT_STOP"
    g2 = gov()
    g2.observe(Sample(0, 23, 0.0, 80_000))
    d = g2.observe(Sample(0, 24, 0.0, 74_000))       # new day, just under the line: stays throttled
    assert d.level == "THROTTLE" and d.reason == "HYSTERESIS"
    assert g2.observe(Sample(0, 25, 0.0, 74_500)).level == "THROTTLE"
    g3 = gov()
    g3.observe(Sample(0, 23, 0.0, 80_000))
    assert g3.observe(Sample(0, 24, 0.0, 70_000)).level == "NORMAL"


def test_projected_overrun_throttles_early_and_scales_batch():
    g = AdaptiveGovernor(20)
    g.observe(Sample(0, 0, 0.0, 0))
    d = g.observe(Sample(0, 1, 0.5, 0))              # 0.5 CU/h * 719 h left = far past 95 %
    assert d.level == "THROTTLE" and d.reason == "PROJECTED_OVERRUN"
    assert 1 <= d.claim_limit < 10 and d.projected_ratio > 1


def test_adaptive_off_ignores_projection():
    g = gov()
    g.observe(Sample(0, 0, 0.0, 0))
    assert g.observe(Sample(0, 1, 0.5, 0)).level == "NORMAL"


def test_new_month_resets_burn_rate():
    g = AdaptiveGovernor(20)
    g.observe(Sample(0, 718, 60.0, 0))
    g.observe(Sample(0, 719, 61.0, 0))
    d = g.observe(Sample(1, 0, 0.0, 0))
    assert d.level == "NORMAL" and d.projected_ratio == 0.0


def test_zero_batch_never_claims():
    d = AdaptiveGovernor(0).observe(Sample(0, 0, 80.0, 0))
    assert d.claim_limit == 0 and not d.allow_new_claims
