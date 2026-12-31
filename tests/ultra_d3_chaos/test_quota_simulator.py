"""75 / 85 / 95 % guard simulator over whole billing months."""
import pytest

from core_os.quota_governor import simulator as sim

NAMES = sorted(sim.SCENARIOS)


@pytest.mark.parametrize("name", NAMES)
def test_scenario_passes(name):
    r = sim.simulate(sim.SCENARIOS[name])
    assert r.verdict == "PASS", r
    assert r.claims_while_stopped == 0 and r.final_cu_ratio < 1.0


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("seed", range(1, 9))
def test_invariants_hold_for_any_seed(name, seed):
    cfg = sim.SCENARIOS[name]
    for adaptive in (True, False):
        r = sim.simulate(sim.SimConfig(**{**cfg.__dict__, "seed": seed, "adaptive": adaptive}))
        assert r.verdict == "PASS"


def test_simulation_is_deterministic():
    cfg = sim.SCENARIOS["heavy_month"]
    assert sim.simulate(cfg) == sim.simulate(cfg)


def test_every_fault_holds_and_recovery_follows():
    r = sim.simulate(sim.SCENARIOS["telemetry_faults"])
    assert r.fault_holds == len(sim.SCENARIOS["telemetry_faults"].faults) and r.fault_misses == 0
    assert r.recovery_holds >= 3
    assert {k for k in r.reasons if k.startswith("TELEMETRY:")} >= {
        "TELEMETRY:CU_NAN_OR_INF", "TELEMETRY:CU_MISSING", "TELEMETRY:CU_NEGATIVE",
        "TELEMETRY:EAC_NAN_OR_INF", "TELEMETRY:EAC_MISSING", "TELEMETRY:TIME_BACKWARDS",
        "TELEMETRY:CU_NON_MONOTONIC"}


def test_lines_are_crossed_in_order_up_to_hard_stop():
    c = sim.threshold_crossings(sim.SCENARIOS["idle_burn_to_hard_stop"])
    assert c["THROTTLE"] < c["SOFT_STOP"] < c["HARD_STOP"]
    r = sim.simulate(sim.SCENARIOS["idle_burn_to_hard_stop"])
    assert r.hours_at["HARD_STOP"] > 0 and 0.95 <= r.final_cu_ratio < 1.0


def test_adaptive_delays_soft_stop_compared_to_guard_only():
    for name in ("heavy_month", "steady_light"):
        cfg = sim.SCENARIOS[name]
        guard_only = sim.threshold_crossings(cfg).get("SOFT_STOP", cfg.hours)
        adaptive = sim.simulate(cfg).first_hour.get("SOFT_STOP", cfg.hours)
        assert adaptive > guard_only


def test_eac_flood_is_governed_by_eac_budget():
    r = sim.simulate(sim.SCENARIOS["eac_flood"])
    assert r.reasons.get("EAC", 0) > 0 and r.peak_eac_ratio < 0.95 and r.final_cu_ratio < 0.75
