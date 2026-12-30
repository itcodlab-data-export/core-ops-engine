"""Canary wave state machine: 48 h clean window per promotion, freeze + rollback on critical."""
import pytest

from core_os.safety_guard import CEILINGS, WAVES
from core_os.soak.wave_gate import WAVE_NAMES, HourSignal, WaveGate

CLEAN = HourSignal()


def _run_clean(gate, start, hours):
    for h in range(start, start + hours):
        gate.observe(h, CLEAN)
    return start + hours


def test_waves_come_from_pinned_safety_values():
    assert WAVE_NAMES == ("WAVE_1_2", "WAVE_2_5", "WAVE_3_15", "WAVE_4_50")
    assert WaveGate().window_h == CEILINGS["canary_window_hours"] == 48 and WAVES == (2, 5, 15, 50)


def test_promotes_exactly_after_48_clean_hours():
    g = WaveGate()
    _run_clean(g, 0, 47)
    assert g.wave == "WAVE_1_2" and g.clean_hours == 47
    assert g.observe(47, CLEAN) == "PROMOTED_WAVE_2_5"
    assert (g.wave, g.traffic_pct, g.clean_hours) == ("WAVE_2_5", 5, 0)


def test_full_ladder_then_stays_at_top():
    g = WaveGate()
    h = _run_clean(g, 0, 48 * 3)
    assert [e for _, e in g.promotions()] == ["PROMOTED_WAVE_2_5", "PROMOTED_WAVE_3_15", "PROMOTED_WAVE_4_50"]
    _run_clean(g, h, 100)
    assert g.wave == "WAVE_4_50" and len(g.promotions()) == 3


@pytest.mark.parametrize("signal", [HourSignal(incidents=1), HourSignal(unresolved_unknown=1),
                                    HourSignal(breaker_open=True), HourSignal(incidents=None),
                                    HourSignal(unresolved_unknown=None), HourSignal(breaker_open=None)])
def test_dirty_hour_resets_window(signal):
    g = WaveGate()
    _run_clean(g, 0, 47)
    assert g.observe(47, signal) == "WINDOW_RESET" and g.clean_hours == 0
    _run_clean(g, 48, 47)
    assert g.wave == "WAVE_1_2"
    assert g.observe(95, CLEAN) == "PROMOTED_WAVE_2_5"


def test_critical_incident_freezes_and_rolls_back():
    g = WaveGate()
    h = _run_clean(g, 0, 96)
    assert g.wave == "WAVE_3_15"
    assert g.observe(h, HourSignal(critical=True)) == "FROZEN_ROLLBACK"
    assert (g.wave, g.frozen, g.traffic_pct) == ("WAVE_2_5", True, 0)
    h = _run_clean(g, h + 1, 200)
    assert g.events[-1][1] == "HELD_FROZEN" and g.wave == "WAVE_2_5"        # no promotion while frozen
    g.unfreeze(h)
    _run_clean(g, h + 1, 47)
    assert g.wave == "WAVE_2_5"
    assert g.observe(h + 48, CLEAN) == "PROMOTED_WAVE_3_15"


def test_critical_at_first_wave_freezes_without_rollback():
    g = WaveGate()
    assert g.observe(0, HourSignal(critical=True)) == "FROZEN" and g.wave == "WAVE_1_2" and g.frozen


@pytest.mark.parametrize("bad", [5, 4, "6", 5.5])
def test_hours_must_strictly_increase(bad):
    g = WaveGate()
    g.observe(5, CLEAN)
    with pytest.raises(ValueError):
        g.observe(bad, CLEAN)
