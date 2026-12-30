"""Claim-All-Then-Close lifecycle and BBC fencing (StaleWorkerError fail-closed)."""
from __future__ import annotations

from contextlib import contextmanager

import pytest

from core_os.errors import StaleWorkerError
from core_os.scheduler.batch_claimer import CLAIMED, QUEUED, BatchClaimer, ClaimResult, InMemoryClaimStore


class Conns:
    def __init__(self):
        self.open = 0
        self.opened = 0

    @contextmanager
    def __call__(self):
        self.open += 1
        self.opened += 1
        try:
            yield object()
        finally:
            self.open -= 1


def _setup(n=3):
    store, conns = InMemoryClaimStore(), Conns()
    for i in range(n):
        store.enqueue(f"j{i}")
    return store, conns, BatchClaimer(store, conns)


def test_claim_all_then_close_lifecycle():
    store, conns, bc = _setup(3)
    seen_open = []

    def execute(claim):
        seen_open.append(conns.open)  # no DB connection while the job runs
        return "SUCCEEDED"

    report = bc.run("w1", 10, execute)
    assert report.claimed == 3 and report.committed == ("j0", "j1", "j2")
    assert seen_open == [0, 0, 0] and conns.open == 0
    assert conns.opened == 1 + 3 + 1  # claim, one fence check per job, one commit
    assert {r["state"] for r in store.jobs.values()} == {"SUCCEEDED"}


def test_fencing_tokens_are_monotonic_and_unique():
    store, _, _ = _setup(4)
    a = store.claim_batch(None, "w1", 2)
    b = store.claim_batch(None, "w2", 2)
    tokens = [c.fencing_token for c in a + b]
    assert tokens == sorted(tokens) and len(set(tokens)) == 4
    assert store.claim_batch(None, "w3", 5) == []


def test_superseded_token_stops_before_side_effect():
    store, _, bc = _setup(3)
    side_effects = []

    def execute(claim):
        side_effects.append(claim.job_id)
        if claim.job_id == "j0":
            store.reclaim("j1", "w2")  # reaper hands j1 to another worker mid-batch
        return "SUCCEEDED"

    with pytest.raises(StaleWorkerError) as exc:
        bc.run("w1", 10, execute)
    assert exc.value.job_id == "j1"
    assert side_effects == ["j0"]  # j1 and j2 never ran
    assert store.jobs["j0"]["state"] == "SUCCEEDED"  # already-run result kept
    assert store.jobs["j1"]["owner"] == "w2" and store.jobs["j1"]["state"] == CLAIMED
    assert store.jobs["j2"]["state"] == CLAIMED and store.jobs["j2"]["owner"] == "w1"


def test_commit_rejects_whole_batch_if_any_token_stale():
    store, _, _ = _setup(2)
    claims = store.claim_batch(None, "w1", 2)
    store.reclaim("j1", "w2")
    with pytest.raises(StaleWorkerError):
        store.commit_results(None, [ClaimResult(c.job_id, c.fencing_token, "SUCCEEDED") for c in claims])
    assert [store.jobs[j]["state"] for j in ("j0", "j1")] == [CLAIMED, CLAIMED]


def test_commit_refuses_non_final_state_atomically():
    store, _, _ = _setup(2)
    claims = store.claim_batch(None, "w1", 2)
    with pytest.raises(ValueError):
        store.commit_results(None, [ClaimResult(claims[0].job_id, claims[0].fencing_token, "SUCCEEDED"),
                                    ClaimResult(claims[1].job_id, claims[1].fencing_token, "QUEUED")])
    assert store.jobs["j0"]["state"] == CLAIMED


def test_double_commit_by_same_worker_refused():
    store, _, _ = _setup(1)
    [c] = store.claim_batch(None, "w1", 1)
    res = [ClaimResult(c.job_id, c.fencing_token, "SUCCEEDED")]
    store.commit_results(None, res)
    with pytest.raises(StaleWorkerError):
        store.commit_results(None, res)


def test_job_crash_commits_what_already_ran_then_raises():
    store, conns, bc = _setup(3)

    def execute(claim):
        if claim.job_id == "j1":
            raise RuntimeError("provider exploded")
        return "UNKNOWN"

    with pytest.raises(RuntimeError):
        bc.run("w1", 10, execute)
    assert store.jobs["j0"]["state"] == "UNKNOWN" and store.jobs["j1"]["state"] == CLAIMED
    assert conns.open == 0


def test_limit_bounds_and_empty_queue():
    store, conns, bc = _setup(0)
    for bad in (0, 51):
        with pytest.raises(ValueError):
            bc.run("w1", bad, lambda c: "SUCCEEDED")
    assert bc.run("w1", 5, lambda c: "SUCCEEDED").claimed == 0
    assert conns.opened == 1  # claim only, nothing to commit


def test_unknown_job_in_assert_owner_is_stale():
    store = InMemoryClaimStore()
    with pytest.raises(StaleWorkerError):
        store.assert_owner(None, "ghost", 1)
    store.enqueue("q")
    assert store.jobs["q"]["state"] == QUEUED
