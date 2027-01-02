"""AUDIT-1 track 2/3: 32 workers on PostgreSQL 16 with the default max_connections=100 (never raised to hide leaks).

Claim-All-Then-Close must keep the peak far under the server limit, every job must be sent exactly once, and with
the kill switch on not one of 32 workers may send.
"""
from __future__ import annotations

import threading
import time

import psycopg

from core_os import mbc, upe
from core_os.pause_enforcement import GuardedUPE, SqlEventSink, SqlPauseSource
from core_os.eac import InMemoryEAC
from tests import helpers

WORKERS, JOBS = 32, 48  # 48: under the SH-22 wave cap of one branch (50), which is not the subject here
SERVER_DEFAULT = 100


class PeakSampler(threading.Thread):
    """Counts backends on the test database every few ms from one extra connection."""

    def __init__(self, db) -> None:
        super().__init__(daemon=True)
        self.dsn, self.name_ = db._dsn, psycopg.conninfo.conninfo_to_dict(db._dsn)["dbname"]
        self.peak, self.done = 0, threading.Event()

    def run(self) -> None:
        with psycopg.connect(self.dsn, autocommit=True) as conn:
            while not self.done.is_set():
                n = conn.execute("SELECT count(*) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                                 (self.name_,)).fetchone()[0]
                self.peak = max(self.peak, n)
                time.sleep(0.002)


def run_workers(db, body):
    errors, line = [], threading.Barrier(WORKERS)

    def wrap(w):
        line.wait()
        try:
            body(w)
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)
    threads = [threading.Thread(target=wrap, args=(w,)) for w in range(WORKERS)]
    [t.start() for t in threads]
    [t.join(120) for t in threads]
    return errors


def seed(db, jobs):
    for n in range(1, jobs + 1):
        helpers.make_job(db, n, account=f"acct-{n}")  # own account per job: the hourly ceiling is not the subject


def test_server_keeps_its_default_limit(db):
    with db.session() as conn:
        assert int(conn.execute("SHOW max_connections").fetchone()["max_connections"]) == SERVER_DEFAULT


def test_32_workers_send_every_job_once_and_stay_under_the_limit(db, eac):
    seed(db, JOBS)
    gate, provider, sampler = upe.UPE(db, eac, branch_policy=helpers.BRANCH_POLICY, today=lambda: helpers.TODAY), \
        helpers.RecordingProvider(), PeakSampler(db)
    sampler.start()

    def worker(w):
        while batch := mbc.claim_batch(db, f"w{w}", 2, used_cu_hours=0):
            for job in batch:
                d = gate.authorize(job)
                if d.verdict == "ALLOW":
                    gate.dispatch(job, d.permit, provider)
    errors = run_workers(db, worker)
    sampler.done.set()
    sampler.join()
    assert errors == []
    assert sorted(j for j, _ in provider.sent) == sorted(f"job-{n}" for n in range(1, JOBS + 1))  # each once
    assert sampler.peak <= WORKERS, sampler.peak  # one short session per worker at most; nothing parked
    with db.session() as conn:
        assert conn.execute("SELECT count(*) AS n FROM idempotency_keys").fetchone()["n"] == JOBS
        assert conn.execute("SELECT count(*) AS n FROM mbc_jobs WHERE state <> 'ACCEPTED'").fetchone()["n"] == 0


def test_kill_switch_on_means_zero_sends_from_32_workers(db):
    seed(db, WORKERS)
    with db.session() as conn:
        conn.execute("INSERT INTO control_kill_switch (id, engaged) VALUES (1, FALSE)")
        conn.execute("INSERT INTO tenant_branches VALUES ('mail-b1', 'tenant-1')")
    gate = GuardedUPE(db, InMemoryEAC(), source=SqlPauseSource(db), events=SqlEventSink(db),
                      branch_policy=helpers.BRANCH_POLICY, today=lambda: helpers.TODAY)
    jobs = mbc.claim_batch(db, "w", WORKERS, used_cu_hours=0)
    permits = [gate.authorize(j) for j in jobs]
    assert {d.verdict for d in permits} == {"ALLOW"}
    with db.session() as conn:  # the switch flips after every permit was handed out
        conn.execute("UPDATE control_kill_switch SET engaged = TRUE")
    provider, results = helpers.RecordingProvider(), []
    errors = run_workers(db, lambda w: results.append(gate.dispatch(jobs[w], permits[w].permit, provider)))
    assert errors == [] and provider.sent == []
    assert {(r.status, r.reason) for r in results} == {("HOLD", "EAC:KILL_SWITCH_ON")}
    with db.session() as conn:
        conn.execute("UPDATE control_kill_switch SET engaged = FALSE")  # OFF again: still nothing went out meanwhile
    assert provider.sent == []
