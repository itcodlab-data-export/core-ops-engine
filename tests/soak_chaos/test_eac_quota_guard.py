"""EAC daily quota (< 5 % alert, hard stop before exhaustion) and watermark lag (HOLD when stale)."""
import math

import pytest

from core_os.eac import DEFAULT_MAX_LAG_MS
from core_os.telemetry import eac_quota_guard as g

LIMIT = g.WORKERS_FREE_DAILY_REQUESTS


@pytest.mark.parametrize("used,level", [(0, g.OK), (int(LIMIT * 0.95), g.OK), (int(LIMIT * 0.95) + 1, g.ALERT),
                                        (int(LIMIT * 0.99) - 1, g.ALERT), (int(LIMIT * 0.99), g.HARD_STOP),
                                        (LIMIT, g.HARD_STOP), (LIMIT * 2, g.HARD_STOP)])
def test_quota_levels(used, level):
    assert g.quota_level(used)[0] == level


@pytest.mark.parametrize("bad", [None, -1, math.nan, True, "10"])
def test_missing_quota_is_hard_stop(bad):
    assert g.quota_level(bad) == (g.HARD_STOP, 0.0)
    s = g.evaluate(bad, 1_000, 1_000)
    assert (s.verdict, s.reason, s.alert) == ("BLOCK", "QUOTA_HARD_STOP", "EAC_QUOTA_HARD_STOP")


def test_invalid_limit_is_hard_stop():
    assert g.quota_level(1, daily_limit=0)[0] == g.HARD_STOP


def test_alert_still_allows_with_zero_pii_code():
    s = g.evaluate(int(LIMIT * 0.97), 10_000, 9_000)
    assert (s.verdict, s.quota_level, s.alert) == ("ALLOW", g.ALERT, "EAC_QUOTA_LOW")


@pytest.mark.parametrize("lag,verdict,reason", [(0, "ALLOW", "WATERMARK_FRESH"),
                                                (DEFAULT_MAX_LAG_MS, "ALLOW", "WATERMARK_FRESH"),
                                                (DEFAULT_MAX_LAG_MS + 1, "HOLD", "WATERMARK_STALE"),
                                                (-g.MAX_FUTURE_SKEW_MS, "ALLOW", "WATERMARK_FRESH"),
                                                (-g.MAX_FUTURE_SKEW_MS - 1, "HOLD", "WATERMARK_IN_FUTURE")])
def test_watermark_lag(lag, verdict, reason):
    now = 10_000_000
    v, measured, why = g.watermark_lag(now, now - lag)
    assert (v, why) == (verdict, reason)
    assert measured is not None


@pytest.mark.parametrize("now,wm", [(None, 1), (1, None), (math.nan, 1), (1, math.inf)])
def test_watermark_missing_holds(now, wm):
    assert g.watermark_lag(now, wm) == ("HOLD", None, "WATERMARK_MISSING")
    assert g.evaluate(10, now, wm).verdict == "HOLD"


def test_bad_max_lag_holds():
    assert g.watermark_lag(10, 10, max_lag_ms=0)[0] == "HOLD"


def test_quota_stop_wins_over_fresh_watermark_and_stale_wins_over_ok_quota():
    assert g.evaluate(LIMIT, 1_000, 1_000).verdict == "BLOCK"
    assert g.evaluate(10, 1_000_000, 0).verdict == "HOLD"
    assert g.evaluate(10, 1_000_000, 1_000_000).verdict == "ALLOW"
