"""Fair-share multi-tenant slot scheduler: lane caps, cooldowns, P1 without starvation."""
from __future__ import annotations

from collections import Counter
from datetime import timedelta

import pytest

from core_os.scheduler.slot_scheduler import API, WORKER, SlotJob, SlotScheduler

from .helpers import NOW


def job(jid, tenant="t1", account=None, lane=API, score=50, channel="mail", age_s=0):
    return SlotJob(jid, tenant, account or f"acct-{jid}", channel, lane, score, NOW - timedelta(seconds=age_s))


def test_lane_caps_10_api_and_2_worker():
    s = SlotScheduler()
    s.submit_all(job(f"a{i}") for i in range(15))
    s.submit_all(job(f"w{i}", lane=WORKER, channel="browser") for i in range(5))
    picked = s.pick(NOW)
    c = Counter(j.lane for j in picked)
    assert c[API] == 10 and c[WORKER] == 2
    assert s.pick(NOW) == []  # all slots busy
    s.release(picked[0].job_id)
    again = s.pick(NOW)
    assert len(again) == 1 and again[0].lane == picked[0].lane


@pytest.mark.parametrize("kw", [{"max_api": 11}, {"max_worker": 3}, {"max_api": -1}, {"p1_burst": 0}])
def test_caps_can_never_exceed_ceilings(kw):
    with pytest.raises(ValueError):
        SlotScheduler(**kw)


def test_fair_share_round_robin_across_tenants():
    s = SlotScheduler(max_api=6)
    s.submit_all(job(f"big{i}", tenant="tA", age_s=100 + i) for i in range(20))  # older, busy tenant
    s.submit_all(job(f"small{i}", tenant="tB") for i in range(3))
    picked = s.pick(NOW)
    assert Counter(j.tenant_id for j in picked) == {"tA": 3, "tB": 3}


def test_start_tenant_rotates_between_slices():
    s = SlotScheduler(max_api=1)
    for t in ("tA", "tB", "tC"):
        s.submit_all(job(f"{t}-{i}", tenant=t) for i in range(3))
    order = []
    for _ in range(3):
        [j] = s.pick(NOW)
        order.append(j.tenant_id)
        s.release(j.job_id)
    assert sorted(order) == ["tA", "tB", "tC"]


def test_account_cooldown_and_one_running_job_per_account():
    s = SlotScheduler()
    s.submit_all([job("j1", account="acc"), job("j2", account="acc"), job("j3", account="other")])
    s.set_next_eligible("t1", "other", NOW + timedelta(minutes=30))
    assert [j.job_id for j in s.pick(NOW)] == ["j1"]  # j2 same account busy, j3 cooling down
    s.release("j1", next_eligible_at_utc=NOW + timedelta(minutes=10))
    assert s.pick(NOW + timedelta(minutes=9)) == []
    assert [j.job_id for j in s.pick(NOW + timedelta(minutes=10))] == ["j2"]
    s.release("j2")
    assert [j.job_id for j in s.pick(NOW + timedelta(minutes=30))] == ["j3"]


def test_cooldowns_are_tenant_isolated():
    s = SlotScheduler()
    s.submit_all([job("a", tenant="tA", account="shared-id"), job("b", tenant="tB", account="shared-id")])
    s.set_next_eligible("tA", "shared-id", NOW + timedelta(hours=1))
    assert [j.job_id for j in s.pick(NOW)] == ["b"]


def test_p1_first_but_standard_not_starved():
    s = SlotScheduler(max_api=1, p1_burst=3)
    s.submit_all(job(f"p{i}", score=90, age_s=0) for i in range(10))
    s.submit(job("std", score=40, age_s=999))  # oldest, but low priority
    order = []
    for _ in range(5):
        [j] = s.pick(NOW)
        order.append(j.job_id)
        s.release(j.job_id)
    assert order[:3] == ["p0", "p1", "p2"] and order[3] == "std" and order[4].startswith("p")


def test_p1_threshold_is_85():
    assert job("x", score=85).p1 and not job("y", score=84).p1


def test_standard_only_and_p1_only_queues_drain():
    s = SlotScheduler(max_api=10)
    s.submit_all(job(f"s{i}", score=10) for i in range(4))
    assert len(s.pick(NOW)) == 4
    s2 = SlotScheduler(max_api=10, p1_burst=1)
    s2.submit_all(job(f"p{i}", score=99) for i in range(4))
    assert len(s2.pick(NOW)) == 4


def test_cross_channel_interleave_inside_tenant():
    s = SlotScheduler(max_api=4)
    s.submit_all(job(f"m{i}", channel="mail", age_s=50 - i) for i in range(3))
    s.submit_all(job(f"x{i}", channel="social", age_s=10 - i) for i in range(3))
    channels = [j.channel for j in s.pick(NOW)]
    assert channels == ["mail", "social", "mail", "social"]


def test_naive_times_and_bad_jobs_refused():
    s = SlotScheduler()
    with pytest.raises(ValueError):
        s.pick(NOW.replace(tzinfo=None))
    with pytest.raises(ValueError):
        s.submit(SlotJob("n", "t", "a", "mail", API, 1, NOW.replace(tzinfo=None)))
    with pytest.raises(ValueError):
        s.submit(job("l", lane="GPU"))
    with pytest.raises(ValueError):
        s.set_next_eligible("t", "a", NOW.replace(tzinfo=None))
    s.submit(job("d"))
    with pytest.raises(ValueError):
        s.submit(job("d"))
    with pytest.raises(ValueError):
        s.submit(SlotJob("e", "", "a", "mail", API, 1, NOW))


def test_empty_scheduler_picks_nothing():
    assert SlotScheduler().pick(NOW) == []
