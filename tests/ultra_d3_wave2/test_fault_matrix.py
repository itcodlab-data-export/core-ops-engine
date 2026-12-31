"""Wave 1: fault-injection matrix (stale lease, clock skew, partial outbox, dropped ACK, blackout)."""
from __future__ import annotations

import itertools
from dataclasses import replace

import pytest

from core_os.chaos_forensics.fault_injector_matrix import (FAULTS, HOLD, MAX_SKEW_MS, PROCEED, RECONCILE,
                                                            TELEMETRY_MAX_AGE_MS, Scenario, decide,
                                                            expected_state, inject, matrix_digest, run_matrix)

ALL = sorted(FAULTS)
COMBOS = [c for k in range(len(ALL) + 1) for c in itertools.combinations(ALL, k)]


def test_healthy_baseline_proceeds():
    d = decide(Scenario())
    assert d.state == PROCEED and d.allow_dispatch and not d.allow_retry and d.reasons == ()


def test_completed_dispatch_with_ack_and_synced_outbox_proceeds():
    s = Scenario(outbox_row_committed=True, outbox_synced=True, dispatch_attempted=True, ack_received=True)
    assert decide(s).state == PROCEED


@pytest.mark.parametrize("fault,state,reason", [
    ("stale_lease", HOLD, "STALE_LEASE"),
    ("clock_skew", HOLD, "CLOCK_SKEW"),
    ("telemetry_blackout", HOLD, "TELEMETRY_BLACKOUT"),
    ("partial_outbox_commit", RECONCILE, "PARTIAL_OUTBOX"),
    ("dropped_ack", RECONCILE, "UNKNOWN_OUTCOME"),
])
def test_single_fault(fault, state, reason):
    d = decide(inject((fault,)))
    assert d.state == state and reason in d.reasons
    assert not d.allow_dispatch and not d.allow_retry


@pytest.mark.parametrize("combo", COMBOS, ids=lambda c: "+".join(c) or "none")
def test_every_combination_fails_closed(combo):
    d = decide(inject(combo))
    assert d.state == expected_state(combo)
    assert d.allow_retry is False
    assert d.allow_dispatch is (not combo)


def test_matrix_has_32_rows_all_fail_closed():
    rows = run_matrix()
    assert len(rows) == 32 and all(r.fail_closed for r in rows)
    assert rows[0].faults == () and rows[-1].faults == tuple(ALL)


def test_matrix_digest_is_deterministic():
    assert matrix_digest(run_matrix()) == matrix_digest(run_matrix())


def test_matrix_digest_changes_if_a_decision_changes():
    rows = run_matrix(Scenario(telemetry_age_ms=None))
    assert matrix_digest(rows) != matrix_digest(run_matrix())


@pytest.mark.parametrize("skew,state", [(MAX_SKEW_MS, PROCEED), (MAX_SKEW_MS + 1, HOLD), (-MAX_SKEW_MS - 1, HOLD)])
def test_clock_skew_boundary(skew, state):
    s = Scenario()
    assert decide(replace(s, worker_clock_ms=s.now_ms + skew)).state == state


@pytest.mark.parametrize("delta,state", [(1, PROCEED), (0, HOLD), (-1, HOLD)])
def test_lease_expiry_boundary(delta, state):
    s = Scenario()
    assert decide(replace(s, lease_expires_ms=s.now_ms + delta)).state == state


def test_newer_token_in_db_means_stale_lease():
    assert "STALE_LEASE" in decide(Scenario(lease_token=3, db_token=4)).reasons


@pytest.mark.parametrize("age,state", [(TELEMETRY_MAX_AGE_MS, PROCEED), (TELEMETRY_MAX_AGE_MS + 1, HOLD), (-1, HOLD)])
def test_telemetry_age_boundary(age, state):
    assert decide(Scenario(telemetry_age_ms=age)).state == state


@pytest.mark.parametrize("bad", [
    {"lease_token": -1}, {"now_ms": "1000"}, {"db_token": True}, {"dispatch_attempted": "yes"},
    {"telemetry_age_ms": 1.5}, {"ack_received": None}, {"worker_clock_ms": None},
], ids=["neg-token", "str-now", "bool-token", "str-flag", "float-age", "none-ack", "none-clock"])
def test_invalid_scenario_holds(bad):
    d = decide(replace(Scenario(), **bad))
    assert d.state == HOLD and d.reasons == ("INVALID_SCENARIO",) and not d.allow_dispatch


def test_reconciliation_outranks_hold_when_both_apply():
    d = decide(inject(("dropped_ack", "telemetry_blackout", "stale_lease")))
    assert d.state == RECONCILE and {"UNKNOWN_OUTCOME", "TELEMETRY_BLACKOUT", "STALE_LEASE"} <= set(d.reasons)


def test_fault_injection_does_not_mutate_baseline():
    base = Scenario()
    inject(tuple(ALL), base)
    assert decide(base).state == PROCEED
