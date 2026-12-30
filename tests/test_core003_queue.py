"""CORE-003: MBC queue (Claim-All-Then-Close), CO1 pacing, BBC fencing, CU guard."""
import threading
from collections import Counter

import psycopg
import pytest

from core_os import cu_guard, mbc, scheduler
from core_os.errors import CapacityExhausted, StaleWorkerError
from core_os.mbc import Job

from .helpers import expire_lease, make_job


def test_enqueue_is_idempotent(db):
    make_job(db, 1)
    assert mbc.enqueue(db, job_id="job-1", branch="mail-b1", account_id="acct-1", prospect_key="p-1",
                       contact_hmac="x") is False


def test_claim_bumps_fence_and_generation(db):
    make_job(db, 1)
    [job] = mbc.claim_batch(db, "w1", 10, used_cu_hours=1)
    assert job.state == "CLAIMED" and job.fencing_token == 1 and job.lease_generation_id
    assert mbc.claim_batch(db, "w2", 10, used_cu_hours=1) == []  # leased: nothing to claim


def test_claim_batch_is_bounded(db):
    for n in range(1, 8):
        make_job(db, n)
    assert len(mbc.claim_batch(db, "w1", 3, used_cu_hours=0)) == 3
    assert len(mbc.claim_batch(db, "w1", 100, used_cu_hours=0)) == 4


def test_claim_closes_connection_before_returning(db, monkeypatch):
    opened, closed = [], []
    real = psycopg.connect

    def spy(*a, **kw):
        conn = real(*a, **kw)
        opened.append(conn)
        orig = conn.close
        conn.close = lambda: (closed.append(conn), orig())[1]
        return conn

    monkeypatch.setattr(psycopg, "connect", spy)
    make_job(db, 1)
    opened.clear(); closed.clear()
    mbc.claim_batch(db, "w1", 5, used_cu_hours=0)
    assert len(opened) == 1 and len(closed) == 1 and opened[0].closed


def test_concurrent_claimers_never_share_a_job(db):
    for n in range(1, 41):
        make_job(db, n)
    results: dict[str, list[str]] = {}
    barrier = threading.Barrier(4)

    def worker(name):
        barrier.wait()
        got = []
        while batch := mbc.claim_batch(db, name, 3, used_cu_hours=0):
            got += [j.job_id for j in batch]
        results[name] = got

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    all_ids = [j for ids in results.values() for j in ids]
    assert len(all_ids) == 40 and len(set(all_ids)) == 40


def test_fenced_write_requires_current_token(db):
    make_job(db, 1)
    [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
    expire_lease(db, "job-1")
    [b] = mbc.claim_batch(db, "B", 1, used_cu_hours=0)
    assert b.fencing_token == a.fencing_token + 1
    with pytest.raises(StaleWorkerError):
        with db.session() as conn:
            mbc.fenced_set_state(conn, a.job_id, a.fencing_token, "AUTHORIZED", mbc.PRE_DISPATCH_STATES,
                                 require_live_lease=True)
    with db.session() as conn:
        mbc.fenced_set_state(conn, b.job_id, b.fencing_token, "AUTHORIZED", mbc.PRE_DISPATCH_STATES,
                             require_live_lease=True)
    assert mbc.get_job(db, "job-1").state == "AUTHORIZED"


def test_expired_lease_blocks_pre_dispatch_write(db):
    make_job(db, 1)
    [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
    expire_lease(db, "job-1")
    with pytest.raises(Exception, match="illegal transition|lease expired"):
        with db.session() as conn:
            mbc.fenced_set_state(conn, a.job_id, a.fencing_token, "AUTHORIZED", mbc.PRE_DISPATCH_STATES,
                                 require_live_lease=True)


def test_reaper_moves_dead_dispatch_to_reconciliation(db):
    make_job(db, 1)
    [a] = mbc.claim_batch(db, "A", 1, used_cu_hours=0)
    with db.session() as conn:
        mbc.fenced_set_state(conn, a.job_id, a.fencing_token, "DISPATCHING", mbc.PRE_DISPATCH_STATES,
                             require_live_lease=True)
    expire_lease(db, "job-1")
    assert mbc.reap_expired_dispatches(db) == ["job-1"]
    job = mbc.get_job(db, "job-1")
    assert job.state == "RECONCILIATION_REQUIRED" and job.fencing_token == a.fencing_token + 1
    assert mbc.claim_batch(db, "B", 5, used_cu_hours=0) == []  # never re-claimed blindly


@pytest.mark.parametrize("used,level,limit,claims", [
    (0, "NORMAL", 10, True), (74.9, "NORMAL", 10, True), (75, "THROTTLE", 5, True),
    (84.9, "THROTTLE", 5, True), (85, "SOFT_STOP", 0, False), (94.9, "SOFT_STOP", 0, False),
    (95, "HARD_STOP", 0, False), (250, "HARD_STOP", 0, False), (None, "HARD_STOP", 0, False),
    (-1, "HARD_STOP", 0, False), (float("nan"), "HARD_STOP", 0, False),
])
def test_cu_guard_thresholds(used, level, limit, claims):
    s = cu_guard.evaluate(used, 10)
    assert (s.level, s.claim_limit, s.allow_new_claims) == (level, limit, claims)


def test_cu_guard_stops_claims(db):
    make_job(db, 1)
    assert mbc.claim_batch(db, "w", 10, used_cu_hours=86) == []
    assert mbc.claim_batch(db, "w", 10, used_cu_hours=None) == []
    assert len(mbc.claim_batch(db, "w", 10, used_cu_hours=80)) == 1


def _job(i, platform, channel):
    return Job(f"j{i:03d}", "b", "a", f"p{i}", f"h{i}", "US", platform, channel, "send", "CLAIMED", 1, None, "w", {})


def test_co1_slices_respect_ceilings_and_interleave():
    jobs = ([_job(i, "mail", "mail") for i in range(25)] + [_job(100 + i, "linkedin", "browser") for i in range(5)]
            + [_job(200 + i, "x", "api") for i in range(8)])
    slices = scheduler.plan_slices(jobs, seed=7)
    assert sum(len(s.jobs) for s in slices) == 38
    assert {j.job_id for s in slices for j in s.jobs} == {j.job_id for j in jobs}
    for s in slices:
        assert s.count("api") <= 10 and s.count("browser") <= 2
        assert s.start_offset_s == s.index * 600
    first = [j.platform for j in slices[0].jobs]
    assert len(set(first[:3])) == 3  # first jobs alternate across platforms
    assert scheduler.plan_slices(jobs, seed=7)[0].jobs == slices[0].jobs  # deterministic per seed


def test_co1_runtime_gate_hard_ceiling():
    gate = scheduler.ConcurrencyGate()
    for _ in range(10):
        gate.acquire("api")
    with pytest.raises(CapacityExhausted):
        gate.acquire("api")
    gate.acquire("browser"); gate.acquire("browser")
    with pytest.raises(CapacityExhausted):
        gate.acquire("browser")
    gate.release("browser")
    gate.acquire("browser")
    assert gate.in_use("api") == 10 and gate.in_use("browser") == 2


def test_co1_gate_under_thread_contention():
    gate = scheduler.ConcurrencyGate(max_api=10, max_browser=2)
    outcome = Counter()
    lock = threading.Lock()
    barrier = threading.Barrier(50)

    def grab(kind):
        barrier.wait()
        try:
            gate.acquire(kind)
            r = "ok"
        except CapacityExhausted:
            r = "full"
        with lock:
            outcome[(kind, r)] += 1

    threads = [threading.Thread(target=grab, args=("api" if i % 2 else "browser",)) for i in range(50)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert outcome[("api", "ok")] == 10 and outcome[("browser", "ok")] == 2
