"""1,000 cycles against real PostgreSQL: memory growth, database hold time and projected Neon compute."""
from __future__ import annotations

import gc
import statistics
import time
import tracemalloc
from datetime import datetime, timezone

import pytest

from core_os import cu_guard, inbound, mbc, secret_broker, upe
from core_os.eac import InMemoryEAC

from ..helpers import TODAY, make_job
from .harness import MIN_CU, MeteredDatabase, NoOpenSession, every, monthly_cu_hours

KEY = b"k" * 32
CYCLES, WARMUP, BATCH = 1000, 200, 10
MB = 1024 * 1024
VM_BUDGET_MB = 1.57 * 1024          # process budget on the 2 GB VM
MAX_GROWTH_MB = 4.0                 # whole process, test doubles included, over the 800 cycles after warm-up
MAX_CORE_BYTES_PER_CYCLE = 128      # held by core_os and psycopg themselves: a leak of even one row would exceed this
ACCOUNTS = 100                      # ten sends each: the hourly ceiling of SH-50


class Provider:
    """Counts sends and keeps nothing else, so growth can only come from the code under test."""

    def __init__(self, lose_outcome: bool = False) -> None:
        self.count, self.lose_outcome = 0, lose_outcome

    def send(self, job, idempotency_key):
        self.count += 1
        if self.lose_outcome:
            raise TimeoutError
        return "msg"


def core_bytes() -> int:
    gc.collect()
    keep = [tracemalloc.Filter(True, f"*/{name}/*") for name in ("core_os", "psycopg")]
    return sum(t.size for t in tracemalloc.take_snapshot().filter_traces(keep).traces)


def sent_check(kind: str, n: int, **payload) -> dict:
    source = "provider_sent_check" if kind.startswith("provider") else "mail_provider"
    e = {"event_id": f"{kind}-{n}", "type": kind, "source": source, "payload": payload,
         "event_ts": datetime.now(timezone.utc).isoformat()}
    return {**e, "signature": inbound.sign(e, KEY)}


@pytest.fixture()
def bench(db, clock):
    """Runs the 1,000 cycles once and returns what was measured."""
    branches = [f"mail-b{i}" for i in range(4)]
    for n in range(CYCLES):
        a = n % ACCOUNTS
        make_job(db, n, branch=branches[a % 4], account=f"acct-{a}")
    with db.session() as conn:
        conn.execute("UPDATE account_pools SET trust_score = 100")
        conn.execute("ANALYZE")
    metered = MeteredDatabase(db)
    eac = NoOpenSession(metered, InMemoryEAC(clock_ms=clock))
    ok, lost = NoOpenSession(metered, Provider()), NoOpenSession(metered, Provider(lose_outcome=True))
    gate = upe.UPE(metered, eac, branch_policy={b: {"send"} for b in branches}, today=lambda: TODAY)
    inbox = inbound.InboundProcessor(metered, KEY, eac=eac)
    results: dict[str, int] = {}

    def note(what: str) -> None:
        results[what] = results.get(what, 0) + 1

    def cycle(job: mbc.Job) -> None:
        n = int(job.job_id.split("-")[1])
        kind = n % 10
        if kind == 9:  # opt-out arrives before the send
            inbox.process(sent_check("opt_out", n, contact_hmac=job.contact_hmac))
            return note(gate.authorize(job).rule)
        d = gate.authorize(job)
        assert d.permit, d.rule
        if kind == 8:  # outcome lost, then settled by the provider's sent check
            r = gate.dispatch(job, d.permit, lost)
            assert r.status == "RECONCILIATION_REQUIRED"
            return note(inbox.process(sent_check("provider_not_sent", n, job_id=job.job_id)).action)
        note(gate.dispatch(job, d.permit, ok).status)

    done, marks, started = 0, [], time.perf_counter()
    gc.collect()
    tracemalloc.start()
    try:
        while done < CYCLES:
            jobs = mbc.claim_batch(metered, "w", BATCH, used_cu_hours=10)
            assert jobs, f"queue empty after {done}"
            for job in jobs:
                cycle(job)
            done += len(jobs)
            if done == WARMUP:
                core = core_bytes()
                tracemalloc.reset_peak()
                marks.append(tracemalloc.get_traced_memory()[0])
        end, peak = tracemalloc.get_traced_memory()
        core = core_bytes() - core
    finally:
        tracemalloc.stop()
    return {"results": results, "growth_mb": (end - marks[0]) / MB,
            "core_per_cycle": core / (CYCLES - WARMUP), "peak_mb": peak / MB, "held": metered.held_s,
            "wall_s": time.perf_counter() - started, "externals": eac.calls + ok.calls + lost.calls,
            "violations": eac.violations + ok.violations + lost.violations, "open_now": metered.open_now,
            "sent": ok._target.count}


def test_1000_cycles_stay_inside_memory_hold_time_and_compute_budgets(bench):
    b, held = bench, bench["held"]
    # Every cycle ended the way it should: 800 sent, 100 lost and settled, 100 suppressed.
    assert b["results"] == {"ACCEPTED": 800, "aborted": 100, "SUPPRESSED": 100} and b["sent"] == 800

    # Memory: no buffer grows with the number of cycles.
    assert b["core_per_cycle"] < MAX_CORE_BYTES_PER_CYCLE
    assert b["growth_mb"] < MAX_GROWTH_MB and b["peak_mb"] < VM_BUDGET_MB / 10

    # Claim-All-Then-Close: no session is open during any provider or EAC call, and none leaks.
    assert b["externals"] >= 2 * CYCLES * 0.8 and b["violations"] == 0 and b["open_now"] == 0
    hold = {"median_ms": statistics.median(held) * 1000, "p99_ms": statistics.quantiles(held, n=100)[98] * 1000}
    assert hold["p99_ms"] < 1000

    # Compute: hourly runs that send the 1,000 cycles spread over the day, at the measured database time.
    db_s = sum(held)
    used = monthly_cu_hours(every(3600), busy_s=db_s / 24)
    state = cu_guard.evaluate(used, BATCH)
    assert used < cu_guard.THROTTLE_AT * cu_guard.NEON_FREE_CU_HOURS and state.level == "NORMAL"

    numbers = {"core_bytes_per_cycle": round(b["core_per_cycle"], 1), "growth_mb": round(b["growth_mb"], 2), "peak_mb": round(b["peak_mb"], 2), "sessions": len(held),
               "hold_median_ms": round(hold["median_ms"], 2), "hold_p99_ms": round(hold["p99_ms"], 2),
               "db_ms_per_cycle": round(db_s / CYCLES * 1000, 1),
               "wall_s": round(b["wall_s"], 1), "cu_hours_hourly": round(used, 1)}
    print("\nBENCH", numbers)


def test_compute_model_matches_the_plan_arithmetic():
    """0.25 CU for 400 hours is the whole free budget; one short run costs its work plus five idle minutes."""
    assert MIN_CU * 400 == cu_guard.NEON_FREE_CU_HOURS
    assert monthly_cu_hours([0], busy_s=60) == pytest.approx(31 * 360 / 3600 * 0.25)
    assert monthly_cu_hours(every(60), busy_s=1) == pytest.approx(31 * 24 * 0.25, rel=0.01)  # never suspends


@pytest.mark.parametrize("schedule,busy_s,level", [
    (every(3600), 60, "NORMAL"),                              # hourly, all day
    (every(1800), 60, "NORMAL"),                              # twice an hour, all day
    (every(600, from_hour=9, to_hour=17), 60, "NORMAL"),      # one run per 10-minute slice, 8 working hours
    (every(600), 60, "HARD_STOP"),                            # one run per 10-minute slice, day and night
])
def test_which_schedules_fit_the_free_budget(schedule, busy_s, level):
    """The last row is the warning: polling every CO1 slice around the clock uses up the month early."""
    used = monthly_cu_hours(schedule, busy_s)
    assert cu_guard.evaluate(used, BATCH).level == level, f"{used:.1f} CU hours"


def test_an_overspent_month_stops_claiming(db):
    make_job(db, 1)
    limits = [len(mbc.claim_batch(db, "w", 10, used_cu_hours=u)) for u in (100.0, 95.0, 85.0)]
    assert limits == [0, 0, 0] and len(mbc.claim_batch(db, "w", 10, used_cu_hours=84.9)) == 1


def test_the_secret_registry_keeps_every_lease_token():
    """Known cost, pinned: SecretBroker registers each lease token for redaction and never forgets it.
    It is small per lease, but it grows for the life of the process and every log line scans all of it."""
    broker = secret_broker.SecretBroker(secret_broker.KeyRing({1: b"r" * 32}))
    env = broker.seal("b", "a", "bench-plain-0001")
    known = set(secret_broker._REGISTRY)
    tracemalloc.start()
    try:
        for _ in range(1000):
            broker.redeem(broker.issue_lease("b", "a", env))
        grown = tracemalloc.get_traced_memory()[0]
        added = secret_broker._REGISTRY - known
        assert len(added) == 1000 and broker._leases == {}
        assert grown / 1000 < 1024, f"{grown / 1000:.0f} bytes per lease"
    finally:
        tracemalloc.stop()
        secret_broker._REGISTRY.intersection_update(known)
