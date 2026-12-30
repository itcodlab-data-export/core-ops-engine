"""Zero-PII, numeric-only telemetry snapshot."""
import json
import math

import pytest

from core_os.telemetry import cu_budget_guard as cu, eac_quota_guard as eacq, idle_zero_poll as idle
from core_os.telemetry import metrics_collector as mc


def _parts(cu_pct=40.0):
    return (cu.evaluate(cu_pct, 0.25), eacq.evaluate(1_000, 50_000, 49_000),
            idle.verify_idle_window([], 0, 300, 0))


def test_snapshot_shape_and_values():
    snap = mc.snapshot(*_parts(), {"jobs_held": 3, "deliveries": 12}, at_epoch_s=1_767_000_000)
    assert snap["schema"] == mc.SCHEMA
    assert snap["neon"] == {"tier": "NORMAL", "verdict": "ALLOW", "cu_pct": 40.0, "storage_pct": 25.0,
                            "poll_factor": 1.0}
    assert snap["eac"] == {"verdict": "ALLOW", "quota_level": "OK", "remaining_pct": 99.0, "lag_ms": 1000.0}
    assert snap["idle"] == {"ok": 1, "active_connections": 0, "activity_in_window": 0, "suspend_eligible": 1}
    assert snap["counters"] == {"deliveries": 12, "jobs_held": 3}


def _leaves(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _leaves(v)
    else:
        yield obj


def test_every_leaf_is_a_number_or_a_closed_enum_code():
    snap = mc.snapshot(*_parts(97.0), {"x": 1}, at_epoch_s=1)
    for leaf in _leaves(snap):
        assert isinstance(leaf, (int, float)) or leaf in mc.ENUMS or leaf == mc.SCHEMA


def test_hard_stop_snapshot_uses_codes_only():
    snap = mc.snapshot(cu.evaluate(None, None), eacq.evaluate(None, None, None),
                       idle.verify_idle_window([], 0, 1, None), at_epoch_s=1)
    assert snap["neon"]["tier"] == "TIER_3_HARD_STOP" and snap["eac"]["verdict"] == "BLOCK"
    assert snap["eac"]["lag_ms"] == -1 and snap["idle"]["active_connections"] == -1


@pytest.mark.parametrize("counters", [{"contact": "someone@example.test"}, {"n": math.nan}, {"n": True},
                                      {"Bad-Name": 1}, {"": 1}, {"n": None}])
def test_non_numeric_or_badly_named_counters_rejected(counters):
    with pytest.raises(mc.TelemetryPIIError):
        mc.snapshot(*_parts(), counters, at_epoch_s=1)


def test_bad_timestamp_rejected():
    with pytest.raises(mc.TelemetryPIIError):
        mc.snapshot(*_parts(), at_epoch_s="now")


def test_unknown_enum_rejected():
    neon, eac, idl = _parts()
    forged = cu.BudgetState("WIDE_OPEN", 0, 0, 1, True, True, False, None, "x")
    with pytest.raises(mc.TelemetryPIIError):
        mc.snapshot(forged, eac, idl, at_epoch_s=1)


def test_json_is_deterministic():
    a = mc.to_json(mc.snapshot(*_parts(), {"b": 2, "a": 1}, at_epoch_s=5))
    b = mc.to_json(mc.snapshot(*_parts(), {"a": 1, "b": 2}, at_epoch_s=5))
    assert a == b and json.loads(a)["counters"] == {"a": 1, "b": 2}
