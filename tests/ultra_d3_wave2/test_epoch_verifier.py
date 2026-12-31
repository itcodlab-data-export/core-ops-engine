"""Wave 1: epoch fencing / split-brain forensics."""
from __future__ import annotations

import pytest

from core_os.chaos_forensics.epoch_verifier import CLEAN, RECONCILIATION_REQUIRED, TraceEvent, verify_trace
from core_os.chaos_forensics.replay_sim import BUGS, simulate_crash_restart
from tests.ultra_d3_wave2.helpers import clean_trace, crash_regrant_trace, ev

EXPECTED = {"zombie_write": "REVOKED_LEASE_USE", "duplicate_dispatch": "DUPLICATE_DISPATCH",
            "split_brain": "FOREIGN_WRITE", "token_reuse": "NON_MONOTONIC_TOKEN",
            "generation_reuse": "NON_MONOTONIC_GENERATION", "clock_regression": "CLOCK_REGRESSION",
            "trace_gap": "TRACE_GAP"}


def test_clean_single_job_trace_is_clean():
    v = verify_trace(clean_trace())
    assert v.state == CLEAN and v.ok and v.violations == ()
    assert v.stats["grants"] == 1 and v.stats["writes"] == 2 and v.stats["dispatches"] == 1


def test_crash_then_regrant_without_redispatch_is_clean():
    v = verify_trace(crash_regrant_trace())
    assert v.ok, v.violations
    assert v.stats["crashes"] == 1 and v.stats["restarts"] == 1 and v.stats["epochs"] == 2


def test_empty_trace_fails_closed():
    v = verify_trace([])
    assert v.state == RECONCILIATION_REQUIRED and v.codes() == {"EMPTY_TRACE"}


def test_non_monotonic_fencing_token():
    t = [ev(1, "GRANT", tok=3, gen=1), ev(2, "RELEASE", tok=3, gen=1), ev(3, "GRANT", worker="w2", tok=3, gen=2)]
    assert "NON_MONOTONIC_TOKEN" in verify_trace(t).codes()


def test_token_going_down_is_caught():
    t = [ev(1, "GRANT", tok=5, gen=1), ev(2, "GRANT", worker="w2", tok=4, gen=2)]
    assert "NON_MONOTONIC_TOKEN" in verify_trace(t).codes()


def test_non_monotonic_generation_across_jobs():
    t = [ev(1, "GRANT", job="a", gen=4), ev(2, "GRANT", job="b", gen=4)]
    assert "NON_MONOTONIC_GENERATION" in verify_trace(t).codes()


def test_stale_writer_after_regrant():
    t = [ev(1, "GRANT"), ev(2, "GRANT", worker="w2", tok=2, gen=2), ev(3, "WRITE", worker="w1", tok=1, gen=1)]
    assert "STALE_WRITE" in verify_trace(t).codes()


def test_epoch_mismatch_with_current_token_is_stale():
    t = [ev(1, "GRANT", tok=2, gen=5), ev(2, "WRITE", tok=2, gen=4)]
    assert "STALE_WRITE" in verify_trace(t).codes()


def test_dual_writer_overlap_within_one_epoch():
    t = [ev(1, "GRANT"), ev(2, "WRITE"), ev(3, "WRITE", worker="w2")]
    codes = verify_trace(t).codes()
    assert {"DUAL_WRITER", "FOREIGN_WRITE"} <= codes


def test_unleased_write():
    assert "UNLEASED_WRITE" in verify_trace([ev(1, "WRITE")]).codes()


def test_unleased_dispatch():
    assert "UNLEASED_WRITE" in verify_trace([ev(1, "DISPATCH", key="k")]).codes()


def test_write_while_crashed():
    t = [ev(1, "GRANT"), TraceEvent(2, "CRASH", "w1", ts_ms=1_020), ev(3, "WRITE")]
    assert "WRITE_WHILE_CRASHED" in verify_trace(t).codes()


def test_zombie_write_after_restart_uses_revoked_lease():
    t = [ev(1, "GRANT"), TraceEvent(2, "CRASH", "w1", ts_ms=1_020), TraceEvent(3, "RESTART", "w1", ts_ms=1_030),
         ev(4, "WRITE")]
    assert verify_trace(t).codes() == {"REVOKED_LEASE_USE"}


def test_write_after_release_is_revoked_use():
    t = [ev(1, "GRANT"), ev(2, "RELEASE"), ev(3, "WRITE")]
    assert verify_trace(t).codes() == {"REVOKED_LEASE_USE"}


def test_duplicate_dispatch_across_crash_restart():
    t = crash_regrant_trace()
    t.insert(7, ev(8, "DISPATCH", worker="w2", tok=2, gen=2, key="job-001:dispatch"))
    t = [TraceEvent(n, e.kind, e.worker, e.job_id, e.fencing_token, e.generation, 1_000 + n * 10, e.dispatch_key)
         for n, e in enumerate(t, start=1)]
    assert verify_trace(t).codes() == {"DUPLICATE_DISPATCH"}


def test_trace_gap_detected():
    t = clean_trace()
    del t[2]
    assert "TRACE_GAP" in verify_trace(t).codes()


def test_trace_must_start_at_seq_one():
    t = [ev(2, "GRANT")]
    assert "TRACE_GAP" in verify_trace(t).codes()


def test_reordered_events_detected():
    t = clean_trace()
    t[1], t[2] = t[2], t[1]
    assert "TRACE_GAP" in verify_trace(t).codes()


def test_clock_regression_detected():
    t = [ev(1, "GRANT", ts=2_000), ev(2, "WRITE", ts=1_999)]
    assert verify_trace(t).codes() == {"CLOCK_REGRESSION"}


def test_equal_timestamps_are_allowed():
    t = [ev(1, "GRANT", ts=5), ev(2, "WRITE", ts=5), ev(3, "RELEASE", ts=5)]
    assert verify_trace(t).ok


@pytest.mark.parametrize("bad", [
    TraceEvent(1, "TELEPORT", "w1", "job"),
    TraceEvent(1, "GRANT", "", "job", 1, 1),
    TraceEvent(1, "GRANT", "w1", "", 1, 1),
    TraceEvent(1, "WRITE", "w1", "job", -1, 1),
    TraceEvent(1, "DISPATCH", "w1", "job", 1, 1, 10, ""),
    TraceEvent("1", "GRANT", "w1", "job", 1, 1),
    TraceEvent(1, "GRANT", "w1", "job", True, 1),
    TraceEvent(1, "GRANT", "w1", 7, 1, 1),
], ids=["unknown-kind", "no-worker", "no-job", "negative-token", "dispatch-no-key", "str-seq", "bool-token",
        "int-job"])
def test_malformed_events_fail_closed(bad):
    v = verify_trace([bad])
    assert v.state == RECONCILIATION_REQUIRED and "MALFORMED" in v.codes()


def test_verdict_digest_is_deterministic():
    t = [ev(1, "WRITE"), ev(3, "GRANT")]
    assert verify_trace(t).digest() == verify_trace(list(t)).digest()
    assert verify_trace(t).digest() != verify_trace(clean_trace()).digest()


@pytest.mark.parametrize("seed", range(40))
def test_simulated_crash_restart_is_clean(seed):
    events = simulate_crash_restart(seed, jobs=8, workers=3, crash_rate=0.45)
    v = verify_trace(events)
    assert v.ok, v.violations
    assert v.stats["dispatches"] == 8          # every job dispatched exactly once


@pytest.mark.parametrize("seed", range(5))
@pytest.mark.parametrize("bug", sorted(EXPECTED))
def test_injected_defect_is_caught(bug, seed):
    v = verify_trace(simulate_crash_restart(seed, bug=bug))
    assert v.state == RECONCILIATION_REQUIRED
    assert EXPECTED[bug] in v.codes()


def test_simulation_is_deterministic_per_seed():
    assert simulate_crash_restart(11) == simulate_crash_restart(11)
    assert simulate_crash_restart(11) != simulate_crash_restart(12)


def test_simulation_rejects_unknown_bug():
    with pytest.raises(ValueError):
        simulate_crash_restart(0, bug="nope")


def test_every_bug_kind_has_an_expected_code():
    assert set(BUGS) - {"none"} == set(EXPECTED)


def test_high_crash_rate_still_terminates_and_is_clean():
    v = verify_trace(simulate_crash_restart(99, jobs=10, crash_rate=1.0))
    assert v.ok and v.stats["crashes"] >= 10 and v.stats["dispatches"] == 10
