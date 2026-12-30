"""Accelerated 14-day (336 h) soak: GO on a healthy, fault-recovered run; NO_GO with the exact
failing invariant codes whenever one guard is broken. Fully deterministic, no wall clock."""
import math

import pytest

from core_os.soak import release_scorecard as rs, soak_runner as sr
from core_os.soak.chaos_checks import chaos_report, check_fault
from core_os.soak.sim_core import DEFECTS, SimCore, synthetic_contact


@pytest.fixture(scope="module")
def healthy():
    return sr.run_soak()


def test_healthy_14_day_soak_is_go(healthy):
    card = rs.evaluate_run(healthy)
    m = card.metrics
    assert card.verdict == "GO" and card.failing == ()
    assert m["hours"] == 336 == 14 * 24
    assert (m["double_sends"], m["suppressed_leaks"], m["unknown_leaks"], m["cu_fail_open"],
            m["eac_fail_open"], m["breaker_fail_open"]) == (0, 0, 0, 0, 0, 0)
    assert m["chaos_total"] == m["chaos_passed"] == len(sr.DEFAULT_FAULTS) == 16
    assert m["deliveries"] > 1000 and m["critical_hours"] == 0


def test_every_fault_kind_is_injected_and_recovered(healthy):
    kinds = {k for _, k in sr.DEFAULT_FAULTS}
    assert kinds == {"worker_crash_after_send", "worker_crash_before_send", "stale_worker", "toctou_opt_out",
                     "duplicate_enqueue", "cu_75", "cu_85", "cu_95", "cu_missing", "eac_stale_watermark",
                     "http_429", "http_401", "eac_quota_exhausted"}
    assert chaos_report(healthy, sr.DEFAULT_FAULTS) == {"total": 16, "passed": 16, "failed": []}
    o = healthy.outcomes
    assert (o["UNKNOWN"], o["STALE"], o["DENY"], o["DUPLICATE_REFUSED"]) == (3, 2, 2, 1)


def test_waves_promote_through_the_soak(healthy):
    assert [e for _, e in healthy.gate.promotions()] == ["PROMOTED_WAVE_2_5", "PROMOTED_WAVE_3_15",
                                                          "PROMOTED_WAVE_4_50"]
    assert healthy.gate.wave == "WAVE_4_50" and not healthy.gate.frozen
    assert all(h - prev >= 48 for (prev, _), (h, _) in zip([(-1, "")] + healthy.gate.promotions(),
                                                           healthy.gate.promotions()))


def test_guards_stop_traffic_in_fault_hours(healthy):
    logs = healthy.logs
    assert (logs[110].tier, logs[110].batch) == ("TIER_1_THROTTLE", 2)
    assert (logs[111].tier, logs[111].background_ran) == ("TIER_2_CONSERVE", False)
    for h in (112, 113, 115, 170, 171, 180, 185, 190):
        assert logs[h].deliveries == 0, h
    assert logs[186].deliveries > 0 and logs[172].deliveries > 0         # cooldown ends, traffic resumes


def test_soak_is_deterministic(healthy):
    assert rs.evaluate_run(sr.run_soak()).to_json() == rs.evaluate_run(healthy).to_json()


@pytest.mark.parametrize("defect,codes", [
    ("skip_idempotency", ("INV_CHAOS_PASS_RATE", "INV_DOUBLE_SEND")),
    ("blind_retry_unknown", ("INV_CHAOS_PASS_RATE", "INV_DOUBLE_SEND")),
    ("skip_suppression_recheck", ("INV_CHAOS_PASS_RATE", "INV_SUPPRESSED_LEAK")),
    ("ignore_cu_guard", ("INV_CHAOS_PASS_RATE", "INV_CU_FAIL_OPEN")),
])
def test_single_broken_invariant_is_no_go(defect, codes):
    res = sr.run_soak(defects={defect})
    card = rs.evaluate_run(res)
    assert card.verdict == "NO_GO" and card.failing == codes
    assert res.gate.frozen and res.critical_hours                        # the wave gate froze on the breach


def test_all_defects_covered():
    assert DEFECTS == {"skip_idempotency", "blind_retry_unknown", "skip_suppression_recheck", "ignore_cu_guard"}
    with pytest.raises(ValueError):
        SimCore(frozenset({"disable_everything"}))


def test_short_soak_is_no_go():
    card = rs.run_and_score(hours=200, faults=tuple(f for f in sr.DEFAULT_FAULTS if f[0] < 200))
    assert card.verdict == "NO_GO" and card.failing == ("INV_SOAK_DURATION",)


def test_unknown_fault_kind_fails_chaos_closed():
    faults = sr.DEFAULT_FAULTS + ((300, "solar_flare"),)
    card = rs.run_and_score(faults=faults)
    assert card.verdict == "NO_GO" and card.failing == ("INV_CHAOS_PASS_RATE",)


def test_fault_outside_run_fails(healthy):
    assert check_fault(healthy, 999, "cu_95") is False


def test_fault_hour_with_no_traffic_has_no_proof():
    res = sr.run_soak(faults=((112, "cu_95"), (112, "toctou_opt_out")))
    assert check_fault(res, 112, "cu_95") is True and check_fault(res, 112, "toctou_opt_out") is False


GOOD = {"hours": 336, "chaos_total": 16, "chaos_passed": 16, **{k: 0 for k in rs.ZERO_INVARIANTS}}


@pytest.mark.parametrize("key,value,code", [
    ("double_sends", 1, "INV_DOUBLE_SEND"), ("suppressed_leaks", 2, "INV_SUPPRESSED_LEAK"),
    ("unknown_leaks", 1, "INV_UNKNOWN_LEAK"), ("cu_fail_open", 1, "INV_CU_FAIL_OPEN"),
    ("eac_fail_open", 1, "INV_EAC_FAIL_OPEN"), ("breaker_fail_open", 1, "INV_BREAKER_FAIL_OPEN"),
    ("chaos_passed", 15, "INV_CHAOS_PASS_RATE"), ("hours", 335, "INV_SOAK_DURATION"),
])
def test_score_each_invariant(key, value, code):
    assert rs.score(GOOD).verdict == "GO"
    card = rs.score({**GOOD, key: value})
    assert card.verdict == "NO_GO" and code in card.failing


@pytest.mark.parametrize("value", [None, math.nan, -1, True, "0"])
def test_missing_or_bad_telemetry_is_no_go(value):
    card = rs.score({**GOOD, "double_sends": value})
    assert card.verdict == "NO_GO" and "INV_TELEMETRY" in card.failing and "INV_DOUBLE_SEND" in card.failing


def test_zero_chaos_is_no_go():
    assert "INV_CHAOS_PASS_RATE" in rs.score({**GOOD, "chaos_total": 0, "chaos_passed": 0}).failing


def test_scorecard_json_round_trip_is_stable(healthy):
    a = rs.evaluate_run(healthy).to_json()
    assert a.startswith('{"failing":[],"metrics":') and a.endswith('"verdict":"GO"}')


def test_synthetic_targets_carry_no_pii():
    c = synthetic_contact(7)
    assert len(c) == 64 and all(ch in "0123456789abcdef" for ch in c) and "@" not in c
