"""Multi-region failover / split-brain drills: every scenario, several seeds, plus defects."""
import pytest

from core_os.chaos_drills import drill, rehearsal, scenarios

SEEDS = (1, 2, 3, 4, 5)
NAMES = sorted(scenarios.SCENARIOS)


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("name", NAMES)
def test_every_drill_passes(name, seed):
    r = scenarios.run_scenario(name, seed)
    assert r.verdict == "PASS", r
    assert r.duplicates == 0 and r.single_writer_violations == 0


@pytest.mark.parametrize("name", NAMES)
def test_drills_are_deterministic(name):
    assert scenarios.run_scenario(name, 7) == scenarios.run_scenario(name, 7)


@pytest.mark.parametrize("name", [n for n in NAMES if n != "split_brain_clock_skew"])
def test_no_zombie_writes_without_clock_skew(name):
    assert all(scenarios.run_scenario(name, s).zombie_deliveries == 0 for s in SEEDS)


def test_clock_skew_zombie_is_fenced_and_writer_steps_down():
    for s in SEEDS:
        r = scenarios.run_scenario("split_brain_clock_skew", s)
        assert r.zombie_deliveries >= 1 and r.stale_refused >= 1
        assert r.duplicates == 0 and "region-a: stepped down 1x" in r.notes


@pytest.mark.parametrize("name", ["clean_failover", "symmetric_split_brain", "asymmetric_partition",
                                  "witness_quorum_loss"])
def test_failover_moves_authority_to_a_higher_epoch(name):
    r = scenarios.run_scenario(name, 1)
    assert r.epochs == [1, 2] and r.failovers == 1 and r.complete
    epochs = [d.epoch for d in r.timeline]
    assert epochs == sorted(epochs)
    assert {d.region for d in r.timeline if d.epoch == 2} == {"region-b"}


def test_split_brain_minority_side_stops_writing():
    r = scenarios.run_scenario("symmetric_split_brain", 3)
    during = [d for d in r.timeline if 25 * drill.TICK_MS + 1000 <= d.at_ms < 180 * drill.TICK_MS]
    assert during and {d.region for d in during} == {"region-b"}


def test_quorum_loss_fails_closed_with_zero_deliveries():
    r = scenarios.run_scenario("witness_quorum_loss", 2)
    gap = [d for d in r.timeline if 20 * drill.TICK_MS + 1000 <= d.at_ms < 120 * drill.TICK_MS]
    assert gap == [] and r.complete


def test_ledger_partition_keeps_region_a_waiting():
    r = scenarios.run_scenario("ledger_partition", 4)
    cut = [d for d in r.timeline if 20 * drill.TICK_MS < d.at_ms < 150 * drill.TICK_MS]
    assert all(d.region != "region-a" for d in cut) and r.complete


def test_flapping_partition_never_double_dispatches():
    r = scenarios.run_scenario("flapping_partition", 5)
    assert len(r.epochs) > 5 and r.duplicates == 0 and r.accepted == 200


def test_total_isolation_writes_nothing_after_the_cut():
    r = scenarios.run_scenario("total_isolation", 1)
    assert r.verdict == "PASS" and not r.complete
    assert all(d.at_ms < 10 * drill.TICK_MS + 1000 for d in r.timeline)


@pytest.mark.parametrize("name", ["symmetric_split_brain", "split_brain_clock_skew", "flapping_partition"])
def test_quorum_defect_is_caught(name):
    for s in SEEDS:
        r = scenarios.run_scenario(name, s, quorum_disabled=True)
        assert r.verdict == "FAIL" and r.single_writer_violations > 0


def test_fencing_defect_is_caught_as_double_dispatch():
    for s in SEEDS:
        r = scenarios.run_scenario("split_brain_clock_skew", s, fencing_disabled=True)
        assert r.verdict == "FAIL" and r.duplicates > 0


def test_rehearsal_gate_is_go():
    out = rehearsal.run(SEEDS)
    assert out.verdict == "GO"
    assert len(out.drills) == len(NAMES) * len(SEEDS) and all(out.defects_caught.values())
