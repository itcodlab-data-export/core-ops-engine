"""Many workers, one job: at most one execution, no double send, every stale worker refused."""
from __future__ import annotations

from collections import Counter

import pytest

from core_os import mbc, upe
from core_os.errors import CoreOSError, StaleWorkerError

from ..helpers import BRANCH_POLICY, TODAY, RecordingProvider, expire_lease, make_job, seed_account
from .harness import race

WORKERS = 16


def gate(db, eac) -> upe.UPE:
    return upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)


def rows(db, sql: str):
    with db.session() as conn:
        return conn.execute(sql).fetchall()


@pytest.mark.parametrize("round_", range(5))
def test_one_job_is_claimed_once(db, round_):
    make_job(db, 1)
    got = race([lambda w=w: mbc.claim_batch(db, f"w{w}", 5, used_cu_hours=0) for w in range(WORKERS)])
    assert sorted(len(x) for x in got) == [0] * (WORKERS - 1) + [1]
    assert mbc.get_job(db, "job-1").fencing_token == 1


def test_many_jobs_are_shared_without_overlap(db):
    seed_account(db)
    for n in range(100):
        mbc.enqueue(db, job_id=f"j{n}", branch="mail-b1", account_id="acct-1", prospect_key=f"p{n}", contact_hmac=f"h{n}")
    got = race([lambda w=w: mbc.claim_batch(db, f"w{w}", 10, used_cu_hours=0) for w in range(WORKERS)])
    ids = [j.job_id for batch in got for j in batch]
    assert len(ids) == len(set(ids)) == 100


@pytest.mark.parametrize("round_", range(3))
def test_takeover_storm_sends_once_and_refuses_every_stale_worker(db, eac, round_):
    """16 generations of workers each hold a real permit for the same job, then all dispatch at once."""
    g, provider, held = gate(db, eac), RecordingProvider(), []
    make_job(db, 1)
    for n in range(WORKERS):
        if n:
            expire_lease(db, "job-1")
        [job] = mbc.claim_batch(db, f"w{n}", 1, used_cu_hours=0)
        d = g.authorize(job)
        assert d.verdict == "ALLOW"
        held.append((job, d.permit))
    assert [j.fencing_token for j, _ in held] == list(range(1, WORKERS + 1))

    got = race([lambda j=j, p=p: g.dispatch(j, p, provider) for j, p in held])
    assert got[-1].status == "ACCEPTED"
    assert all(type(x) is StaleWorkerError for x in got[:-1]), Counter(type(x).__name__ for x in got)
    assert len(provider.sent) == 1 and rows(db, "SELECT count(*) AS n FROM idempotency_keys") == [{"n": 1}]

    def late_write(job):
        with db.session() as conn:
            mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "HELD", ("ACCEPTED",), require_live_lease=False)
    late = race([lambda j=j: late_write(j) for j, _ in held[:-1]])
    assert all(type(x) is StaleWorkerError for x in late) and mbc.get_job(db, "job-1").state == "ACCEPTED"


@pytest.mark.parametrize("round_", range(3))
def test_one_permit_used_by_16_threads_sends_once(db, eac, round_):
    """Same job, same fencing token, same idempotency key: only the state change and the key can stop this."""
    g, provider = gate(db, eac), RecordingProvider()
    make_job(db, 1)
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    permit = g.authorize(job).permit
    got = race([lambda: g.dispatch(job, permit, provider) for _ in range(WORKERS)])
    accepted = [x for x in got if not isinstance(x, Exception) and x.status == "ACCEPTED"]
    refused = [x for x in got if isinstance(x, CoreOSError) or (not isinstance(x, Exception) and x.status in ("HOLD", "DENY"))]
    assert len(accepted) == 1 and len(refused) == WORKERS - 1, got
    assert len(provider.sent) == 1 and rows(db, "SELECT count(*) AS n FROM idempotency_keys") == [{"n": 1}]
    assert rows(db, "SELECT count(*) AS n FROM execution_ledger WHERE to_state = 'ACCEPTED'") == [{"n": 1}]


@pytest.mark.parametrize("round_", range(3))
def test_one_prospect_wanted_by_16_jobs_is_locked_once(db, eac, round_):
    for n in range(WORKERS):
        make_job(db, n, account=f"acct-{n}")
    with db.session() as conn:
        conn.execute("UPDATE mbc_jobs SET prospect_key = 'shared', contact_hmac = 'shared'")
        conn.execute("UPDATE raw_leads_intake SET prospect_key = 'shared', contact_hmac = 'shared'")
    jobs = mbc.claim_batch(db, "w", WORKERS, used_cu_hours=0)
    assert len(jobs) == WORKERS
    g, provider = gate(db, eac), RecordingProvider()
    got = race([lambda j=j: g.authorize(j) for j in jobs])
    assert Counter((d.verdict, d.rule) for d in got) == {("ALLOW", "ALL_GATES_PASSED"): 1, ("HOLD", "PROSPECT_LOCKED"): WORKERS - 1}
    [(winner, permit)] = [(j, d.permit) for j, d in zip(jobs, got) if d.permit]
    assert g.dispatch(winner, permit, provider).status == "ACCEPTED" and len(provider.sent) == 1


def test_reaper_and_worker_race_never_loses_or_repeats_a_send(db, eac):
    """The lease runs out during the send while 8 reapers and the worker's own result write compete."""
    make_job(db, 1)
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    g = gate(db, eac)
    provider = RecordingProvider(before_send=lambda j: expire_lease(db, j.job_id))
    permit = g.authorize(job).permit
    got = race([lambda: g.dispatch(job, permit, provider)] + [lambda: mbc.reap_expired_dispatches(db) for _ in range(8)])
    late = mbc.reap_expired_dispatches(db)
    reaped = [x for batch in (*got[1:], late) for x in batch]
    state = mbc.get_job(db, "job-1").state
    assert len(provider.sent) == 1 and len(reaped) <= 1
    if reaped:
        assert type(got[0]) is StaleWorkerError and state == "RECONCILIATION_REQUIRED"
    else:
        assert got[0].status == "ACCEPTED" and state == "ACCEPTED"
    assert mbc.claim_batch(db, "w2", 5, used_cu_hours=0) == []
