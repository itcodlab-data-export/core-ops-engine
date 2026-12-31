"""Adversarial RLS stress on real Postgres: NOBYPASSRLS role, 32 concurrent workers, connection reuse, hostile
tenant strings, and pause-vs-authorize races. Expected: 0 leaked rows, 0 authorizations while paused."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from psycopg.rows import dict_row

from core_os.tenant_guard.rls_context import MissingTenantContextError, tenant_transaction

from ..helpers import make_job
from .conftest import OPERATOR

WORKERS = 32
HOSTILE = ["tenant-a\x00", "tenant-a'; SET ROLE postgres; --", "tenant-a' OR '1'='1", "%s", "tenant-a\u202e",
           "tenant-a;RESET ROLE", "TENANT-A", "../tenant-a", "tenant-a\r\nX: 1"]


@pytest.fixture()
def seeded(db, system):
    for n in range(1, 9):
        make_job(db, n, branch="mail-b1" if n <= 5 else "mail-b2", account="acct-1" if n <= 5 else "acct-2")
    return {"tenant-a": 5, "tenant-b": 3}


def test_control_role_cannot_bypass_rls(db):
    with db.session() as conn:
        row = conn.execute("SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = 'core_os_control'").fetchone()
    assert (row["rolbypassrls"], row["rolsuper"]) == (False, False)


def test_32_concurrent_workers_never_see_another_tenants_rows(conns, seeded):
    leaks, errors = [], []

    def worker(w: int) -> None:
        for i in range(25):
            tenant = ("tenant-a", "tenant-b", "tenant-c")[(w + i) % 3]
            try:
                with conns.tenant(tenant) as conn:
                    jobs = conn.execute("SELECT count(*) AS n FROM mbc_jobs").fetchone()["n"]
                    mine = conn.execute("SELECT current_setting('app.current_tenant_id') AS t").fetchone()["t"]
                if jobs != seeded.get(tenant, 0) or mine != tenant:
                    leaks.append((tenant, jobs, mine))
            except Exception as exc:  # noqa: BLE001
                errors.append(type(exc).__name__)
    with ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(worker, range(WORKERS)))
    assert (leaks, errors) == ([], [])


def test_a_reused_connection_never_carries_tenant_or_role_over(db, seeded):
    with psycopg.connect(db._dsn, row_factory=dict_row, autocommit=True) as conn:
        for i in range(200):
            tenant = "tenant-a" if i % 2 == 0 else "tenant-b"
            with tenant_transaction(conn, tenant):
                assert conn.execute("SELECT count(*) AS n FROM mbc_jobs").fetchone()["n"] == seeded[tenant]
            after = conn.execute("SELECT current_user AS who, current_setting('app.current_tenant_id', TRUE) AS t").fetchone()
            assert after["who"] != "core_os_control" and not after["t"]
        assert conn.execute("SELECT count(*) AS n FROM mbc_jobs").fetchone()["n"] == 8  # the engine role again


@pytest.mark.parametrize("tenant", HOSTILE)
def test_hostile_tenant_strings_never_open_a_tenant_session(conns, seeded, tenant):
    with pytest.raises(MissingTenantContextError), conns.tenant(tenant):
        pass


def _authorize_attempts(db, job_ids, stop, results) -> None:
    """Each attempt: claim -> AUTHORIZED in one transaction, then read the pause state in the same transaction."""
    with psycopg.connect(db._dsn, row_factory=dict_row) as conn:
        while not stop.is_set():
            for job in job_ids:
                try:
                    with conn.transaction():
                        conn.execute("UPDATE mbc_jobs SET state = 'CLAIMED' WHERE job_id = %s", (job,))
                        conn.execute("UPDATE mbc_jobs SET state = 'AUTHORIZED' WHERE job_id = %s", (job,))
                        paused = conn.execute("SELECT paused FROM control_channel_state WHERE tenant_id = 'tenant-a' "
                                              "AND channel = 'mail'").fetchone()["paused"]
                        results.append(("AUTHORIZED", paused))
                except psycopg.errors.ObjectNotInPrerequisiteState:
                    results.append(("REFUSED", None))


def test_pause_vs_authorize_race_never_authorizes_while_paused(db, a, seeded):
    a.write.pause_or_resume_channel("mail", False, OPERATOR, "start running")  # the state row exists, unpaused
    stop, results = threading.Event(), []
    jobs = [f"job-{n}" for n in range(1, 6)]
    threads = [threading.Thread(target=_authorize_attempts, args=(db, jobs[w % 5:w % 5 + 1], stop, results))
               for w in range(WORKERS)]
    for t in threads:
        t.start()
    for k in range(6):  # flip the pause several times while the workers race
        a.write.pause_or_resume_channel("mail", k % 2 == 0, OPERATOR, f"race {k}", idempotency_key=f"race-{k}")
    a.write.pause_or_resume_channel("mail", True, OPERATOR, "final pause", idempotency_key="race-final")
    stop.set()
    for t in threads:
        t.join(60)
    assert not any(t.is_alive() for t in threads)
    authorized_while_paused = [r for r in results if r == ("AUTHORIZED", True)]
    assert results and authorized_while_paused == []
    with psycopg.connect(db._dsn, row_factory=dict_row) as conn:  # once paused: every attempt is refused
        for job in jobs:
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState), conn.transaction():
                conn.execute("UPDATE mbc_jobs SET state = 'CLAIMED' WHERE job_id = %s", (job,))
                conn.execute("UPDATE mbc_jobs SET state = 'AUTHORIZED' WHERE job_id = %s", (job,))


def test_pause_unknown_holds_every_concurrent_decision(db, a, seeded):
    """A branch without a tenant, or no kill-switch row, is 'pause unknown': every one of 32 workers must hold."""
    from core_os.pause_enforcement.pause_gate import evaluate
    from core_os.pause_enforcement.pause_source import SqlPauseSource
    with db.session() as conn:
        conn.execute("INSERT INTO control_kill_switch (id, engaged) VALUES (1, FALSE) ON CONFLICT (id) DO NOTHING")
        conn.execute("DELETE FROM tenant_branches WHERE branch = 'mail-b1'")  # tenant of job-1..5 now unknown
    source = SqlPauseSource(db)
    with ThreadPoolExecutor(WORKERS) as pool:
        decisions = list(pool.map(lambda n: evaluate(source.read(f"job-{n % 5 + 1}")), range(WORKERS * 4)))
    assert decisions and {(d.allowed, d.code) for d in decisions} == {(False, "TENANT_UNKNOWN")}
