"""Wave 2: simulated 2 -> 5 -> 15 -> 50 % wave progression with 48 h gates and rollback."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core_os.quota_governor_v2.wave_controller import (CLEAN_WINDOW_MS, HOUR_MS, Observation, WaveController,
                                                       simulate, trace_json, verify_audit)
from core_os.safety_guard import WAVES


def events_of(ctl):
    return [(e.event, e.from_pct, e.to_pct, e.reason) for e in ctl.trace]


def test_waves_are_the_pinned_values():
    assert WAVES == (2, 5, 15, 50)


def test_six_month_clean_run_reaches_50_in_order():
    ctl = simulate(6)
    assert ctl.pct == 50
    assert [e.to_pct for e in ctl.trace] == [2, 5, 15, 50]
    assert verify_audit(ctl.trace) == []


def test_promotion_happens_exactly_at_48h():
    ctl = WaveController(0)
    for h in range(1, 48):
        assert ctl.observe(Observation(h * HOUR_MS)) is None
    entry = ctl.observe(Observation(48 * HOUR_MS))
    assert entry.event == "PROMOTE" and (entry.from_pct, entry.to_pct) == (2, 5)


def test_no_promotion_past_the_last_wave():
    ctl = simulate(12)
    assert ctl.pct == 50 and sum(e.event == "PROMOTE" for e in ctl.trace) == 3


def test_soft_stop_rolls_back_one_wave():
    ctl = simulate(1, events={100: "SOFT_STOP"})
    assert ("ROLLBACK", 15, 5, "SOFT_STOP") in events_of(ctl)


def test_hard_stop_rolls_back_to_first_wave():
    ctl = simulate(1, events={150: "HARD_STOP"})
    assert ("ROLLBACK", 50, 2, "HARD_STOP") in events_of(ctl)


def test_error_breach_rolls_back():
    ctl = simulate(1, events={60: "ERROR"})
    assert ("ROLLBACK", 5, 2, "ERROR_BREACH") in events_of(ctl)


def test_rollback_at_first_wave_stays_at_first():
    ctl = simulate(1, events={10: "SOFT_STOP"})
    assert ("ROLLBACK", 2, 2, "SOFT_STOP") in events_of(ctl)


def test_rollback_resets_the_clean_window():
    ctl = simulate(1, events={60: "ERROR"})
    promos = [e.ts_ms for e in ctl.trace if e.event == "PROMOTE"]
    assert promos[1] - 60 * HOUR_MS == CLEAN_WINDOW_MS


def test_throttle_resets_window_without_rollback():
    ctl = simulate(1, events={47: "THROTTLE"})
    first_promo = next(e for e in ctl.trace if e.event == "PROMOTE")
    assert first_promo.ts_ms == (47 + 48) * HOUR_MS
    assert not any(e.event == "ROLLBACK" for e in ctl.trace)


def test_telemetry_gap_resets_window():
    ctl = simulate(1, gaps={20, 21, 22})
    assert ("WINDOW_RESET", 2, 2, "TELEMETRY_GAP") in events_of(ctl)
    first_promo = next(e for e in ctl.trace if e.event == "PROMOTE")
    assert first_promo.ts_ms == (23 + 48) * HOUR_MS


def test_single_missed_hour_is_tolerated():
    ctl = simulate(1, gaps={20})
    assert not any(e.reason == "TELEMETRY_GAP" for e in ctl.trace)


def test_out_of_order_observation_resets_window():
    ctl = WaveController(0)
    ctl.observe(Observation(5 * HOUR_MS))
    entry = ctl.observe(Observation(4 * HOUR_MS))
    assert entry.event == "WINDOW_RESET" and entry.reason == "OUT_OF_ORDER"


@pytest.mark.parametrize("obs", [Observation(HOUR_MS, "BOGUS"), Observation(HOUR_MS, "NORMAL", float("nan")),
                                 Observation(HOUR_MS, "NORMAL", -0.1), Observation(HOUR_MS, "NORMAL", 1.5),
                                 Observation(HOUR_MS, "NORMAL", True), Observation("1", "NORMAL"),
                                 Observation(HOUR_MS, "NORMAL", "0.0")],
                         ids=["bad-level", "nan", "negative", "over-one", "bool", "str-ts", "str-rate"])
def test_invalid_telemetry_rolls_back_to_first(obs):
    ctl = simulate(1)
    ctl.observe(replace(obs, ts_ms=ctl.last_ts + HOUR_MS) if type(obs.ts_ms) is int else obs)
    assert ctl.trace[-1].event == "ROLLBACK" and ctl.trace[-1].reason == "INVALID_TELEMETRY" and ctl.pct == 2


@pytest.mark.parametrize("seed", range(10))
def test_audit_chain_verifies_for_many_seeds(seed):
    ctl = simulate(6, seed=seed, events={200 + seed * 7: "SOFT_STOP", 900: "HARD_STOP", 1500: "THROTTLE"},
                   gaps={2000, 2001, 2002})
    assert verify_audit(ctl.trace) == []


def test_same_seed_same_trace():
    a = simulate(6, seed=3, events={500: "ERROR"})
    b = simulate(6, seed=3, events={500: "ERROR"})
    assert trace_json(a.trace) == trace_json(b.trace)


@pytest.mark.parametrize("tamper", ["reason", "to_pct", "drop", "swap", "skip-wave", "rollback-up", "ts-back",
                                    "no-start"])
def test_tampered_audit_trace_is_detected(tamper):
    trace = list(simulate(3, events={300: "SOFT_STOP"}).trace)
    i = 2
    if tamper == "reason":
        trace[i] = replace(trace[i], reason="looked fine")
    elif tamper == "to_pct":
        trace[i] = replace(trace[i], to_pct=50)
    elif tamper == "drop":
        del trace[i]
    elif tamper == "swap":
        trace[i], trace[i + 1] = trace[i + 1], trace[i]
    elif tamper == "skip-wave":
        trace[1] = replace(trace[1], to_pct=15)
    elif tamper == "rollback-up":
        rb = next(n for n, e in enumerate(trace) if e.event == "ROLLBACK")
        trace[rb] = replace(trace[rb], to_pct=50)
    elif tamper == "ts-back":
        trace[i] = replace(trace[i], ts_ms=0)
    else:
        trace = trace[1:]
    assert verify_audit(trace) != []


def test_empty_trace_does_not_verify():
    assert verify_audit([]) == ["missing START entry"]
