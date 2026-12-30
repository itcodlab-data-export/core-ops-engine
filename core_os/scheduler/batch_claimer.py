"""Claim-All-Then-Close batch contract with BBC fencing.

    1. short DB session: claim up to N jobs, each with a new monotonic fencing_token; close it
    2. run every job with NO database connection open
    3. before each job's side effect: short session, check the token is still the owner's
    4. one short session, one atomic commit of every result, re-checking every token

If any token was superseded (the job was reclaimed by another worker), StaleWorkerError is
raised. At step 3 the batch stops before that job's side effect, and the results of the jobs
that already ran are committed in the same single atomic commit. At step 4 nothing at all is
written; those jobs stay CLAIMED for the reaper and the UPE idempotency keys stop a second send.
A job that raises any other error also aborts the batch, committing what already ran.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, ContextManager, Iterator, Protocol

from ..errors import StaleWorkerError

QUEUED, CLAIMED = "QUEUED", "CLAIMED"
FINAL_STATES = frozenset({"SUCCEEDED", "FAILED", "UNKNOWN"})
MAX_BATCH = 50


@dataclass(frozen=True)
class Claim:
    job_id: str
    fencing_token: int
    worker_id: str


@dataclass(frozen=True)
class ClaimResult:
    job_id: str
    fencing_token: int
    state: str


@dataclass(frozen=True)
class BatchReport:
    claimed: int
    committed: tuple[str, ...]


class ClaimStore(Protocol):
    def claim_batch(self, conn: Any, worker_id: str, limit: int) -> list[Claim]: ...
    def assert_owner(self, conn: Any, job_id: str, fencing_token: int) -> None: ...
    def commit_results(self, conn: Any, results: list[ClaimResult]) -> None: ...


class InMemoryClaimStore:
    """Reference store: same contract as the Postgres queue, no SQL, deterministic."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._token = 0
        self.jobs: dict[str, dict[str, Any]] = {}

    def enqueue(self, job_id: str) -> None:
        with self._lock:
            self.jobs[job_id] = {"state": QUEUED, "token": 0, "owner": None}

    def claim_batch(self, conn: Any, worker_id: str, limit: int) -> list[Claim]:
        with self._lock:
            out = []
            for job_id in sorted(self.jobs):
                row = self.jobs[job_id]
                if len(out) >= limit or row["state"] != QUEUED:
                    continue
                self._token += 1
                row.update(state=CLAIMED, token=self._token, owner=worker_id)
                out.append(Claim(job_id, self._token, worker_id))
            return out

    def reclaim(self, job_id: str, worker_id: str) -> Claim:
        """What the reaper does for an expired lease: a newer token supersedes the old owner."""
        with self._lock:
            self._token += 1
            self.jobs[job_id].update(state=CLAIMED, token=self._token, owner=worker_id)
            return Claim(job_id, self._token, worker_id)

    def assert_owner(self, conn: Any, job_id: str, fencing_token: int) -> None:
        with self._lock:
            if self.jobs.get(job_id, {}).get("token") != fencing_token:
                raise StaleWorkerError(job_id, fencing_token)

    def commit_results(self, conn: Any, results: list[ClaimResult]) -> None:
        with self._lock:  # one transaction: validate everything, then write everything
            for r in results:
                row = self.jobs.get(r.job_id)
                if row is None or row["token"] != r.fencing_token or row["state"] != CLAIMED:
                    raise StaleWorkerError(r.job_id, r.fencing_token)
                if r.state not in FINAL_STATES:
                    raise ValueError("result state must be SUCCEEDED, FAILED or UNKNOWN")
            for r in results:
                self.jobs[r.job_id]["state"] = r.state


class BatchClaimer:
    def __init__(self, store: ClaimStore, connect: Callable[[], ContextManager[Any]]) -> None:
        self.store = store
        self._connect = connect

    @contextmanager
    def _session(self) -> Iterator[Any]:
        with self._connect() as conn:
            yield conn

    def run(self, worker_id: str, limit: int, execute: Callable[[Claim], str]) -> BatchReport:
        """`execute(claim) -> final state` runs with no DB connection open."""
        if not 1 <= limit <= MAX_BATCH:
            raise ValueError(f"limit must be 1..{MAX_BATCH}")
        with self._session() as conn:
            claims = self.store.claim_batch(conn, worker_id, limit)
        results: list[ClaimResult] = []
        try:
            for claim in claims:
                with self._session() as conn:
                    self.store.assert_owner(conn, claim.job_id, claim.fencing_token)  # before side effect
                results.append(ClaimResult(claim.job_id, claim.fencing_token, execute(claim)))
        except BaseException:
            self._commit(results)  # jobs that already ran keep their (still fenced) results
            raise
        self._commit(results)
        return BatchReport(len(claims), tuple(r.job_id for r in results))

    def _commit(self, results: list[ClaimResult]) -> None:
        if results:
            with self._session() as conn:
                self.store.commit_results(conn, results)
