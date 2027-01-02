"""Gate 2, timing: kill switch and pause against 32 racing workers, and a stale worker against a newer lease owner."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from core_os import mbc
from core_os.errors import StaleWorkerError
from core_os.pause_enforcement import SqlPauseSource
from tests import helpers
from tests.db_repositories_integration.conftest import ADMIN, OPERATOR

from .support import WORKERS

BLOCKS = {"kill switch": "UPDATE control_kill_switch SET engaged = TRUE, version = version + 1",
          "channel pause": "INSERT INTO control_channel_state (tenant_id, channel, paused, reason) "
                           "VALUES ('tenant-a', 'mail', TRUE, 'drill')"}


@pytest.mark.parametrize("block", BLOCKS)
def test_a_block_committed_right_after_the_last_question_still_stops_the_send(rig, block):
    """The narrowest window: the pause gate has just answered "clear" and the final transaction has not begun."""
    real, asked = SqlPauseSource(rig.db), []

    class JustTooEarly:
        def read(self, job_id):
            facts = real.read(job_id)
            asked.append(facts)
            if len(asked) == 2:  # 1 = authorize, 2 = dispatch
                rig.sql(BLOCKS[block])
            return facts
    job, upe = rig.job(), rig.upe(source=JustTooEarly())
    permit = upe.authorize(job).permit
    result = upe.dispatch(job, permit, rig.provider)
    assert len(asked) == 2 and asked[1].kill_switch is False
    assert result.status == "HOLD" and rig.provider.sent == []
    assert rig.sql("SELECT count(*) AS n FROM execution_ledger")[0]["n"] == 0


def started(rig) -> int:
    return rig.sql("SELECT count(*) AS n FROM execution_ledger WHERE to_state = 'DISPATCHING'")[0]["n"]


@pytest.mark.parametrize("block", ["kill switch", "channel pause"])
def test_32_workers_start_nothing_after_the_block_is_committed(rig, a, block):
    """A send starts when its DISPATCHING row commits. Once the block has committed, that count may never move again."""
    def switch(on: bool, key: str) -> None:
        if block == "kill switch":
            a.write.toggle_kill_switch(on, ADMIN, "race", idempotency_key=key)
        else:
            a.write.pause_or_resume_channel("mail", on, OPERATOR, "race", idempotency_key=key)

    for n in range(1, WORKERS + 1):
        helpers.make_job(rig.db, n, account=f"acct-{n}")
    jobs = mbc.claim_batch(rig.db, "w", WORKERS, used_cu_hours=1.0)
    switch(False, "start")
    upe, barrier, lock, sent = rig.upe(), threading.Barrier(WORKERS + 1), threading.Lock(), []

    class Provider:
        def send(self, job, key):
            with lock:
                sent.append(job.job_id)
            return "m"

    def work(job):
        permit = upe.authorize(job).permit
        barrier.wait(60)
        time.sleep(int(job.job_id[4:]) % 8 * 0.01)  # spread the workers over the moment of the switch
        return upe.dispatch(job, permit, Provider()).status if permit else "HOLD"
    with ThreadPoolExecutor(WORKERS) as pool:
        running = [pool.submit(work, job) for job in jobs]
        barrier.wait(60)
        time.sleep(0.02)
        switch(True, "block")
        at_block = started(rig)
        statuses = [f.result(120) for f in running]
    assert started(rig) == at_block == len(sent) == statuses.count("ACCEPTED")
    assert set(statuses) <= {"ACCEPTED", "HOLD"}
    assert "HOLD" in statuses  # the switch overtook the queue: waiting senders must not delay it until they are done
    switch(False, "resume")  # ON -> OFF: a new job flows again
    helpers.make_job(rig.db, 99, account="acct-99")
    assert rig.attempt(rig.claim(99))[0] == "ACCEPTED"


def test_switch_state_survives_replay_and_an_unset_switch_blocks(rig, a):
    a.write.toggle_kill_switch(True, ADMIN, "first", idempotency_key="k1")
    a.write.toggle_kill_switch(False, ADMIN, "off", idempotency_key="k2")
    a.write.toggle_kill_switch(True, ADMIN, "on again", idempotency_key="k3")
    a.write.toggle_kill_switch(False, ADMIN, "off", idempotency_key="k2")  # an old OFF request sent once more
    assert rig.sql("SELECT engaged FROM control_kill_switch")[0]["engaged"] is True
    rig.sql("DELETE FROM control_kill_switch")
    assert rig.attempt(rig.job()) == ("HOLD", "PAUSE:KILL_SWITCH_UNKNOWN") and rig.provider.sent == []


# ---------------- fencing ----------------
def takeover(rig, job):
    helpers.expire_lease(rig.db, job.job_id)
    newer = mbc.claim_batch(rig.db, "w2", 1, used_cu_hours=1.0)[0]
    assert newer.fencing_token == job.fencing_token + 1
    return newer


def test_a_stale_worker_with_a_valid_permit_is_rejected(rig):
    job, upe = rig.job(), rig.upe()
    permit = upe.authorize(job).permit
    newer = takeover(rig, job)
    with pytest.raises(StaleWorkerError):
        upe.dispatch(job, permit, rig.provider)
    with pytest.raises(StaleWorkerError):
        upe.authorize(job)
    with pytest.raises(StaleWorkerError):  # lifting the permit's token does not help either
        upe.dispatch(newer, permit, rig.provider)
    assert rig.provider.sent == []
    assert rig.attempt(newer)[0] == "ACCEPTED" and len(rig.provider.sent) == 1


def test_a_guessed_future_token_is_rejected(rig):
    job = rig.job()
    for token in (job.fencing_token + 1, 10**12, 0, -1):
        with pytest.raises(StaleWorkerError):
            rig.upe().authorize(replace(job, fencing_token=token))


def test_32_stale_workers_race_the_owner_and_write_nothing(rig):
    job, upe = rig.job(), rig.upe()
    permit = upe.authorize(job).permit
    newer = takeover(rig, job)
    own = upe.authorize(newer).permit
    barrier = threading.Barrier(WORKERS)

    def race(n):
        barrier.wait(60)
        try:
            return upe.dispatch(newer, own, rig.provider).status if n == 0 else upe.dispatch(job, permit, rig.provider).status
        except StaleWorkerError:
            return "STALE"
    with ThreadPoolExecutor(WORKERS) as pool:
        got = list(pool.map(race, range(WORKERS)))
    assert got[0] == "ACCEPTED" and got[1:] == ["STALE"] * (WORKERS - 1) and len(rig.provider.sent) == 1
    ledger = rig.sql("SELECT DISTINCT fencing_token FROM execution_ledger")
    assert [r["fencing_token"] for r in ledger] == [newer.fencing_token]
    assert rig.sql("SELECT count(*) AS n FROM idempotency_keys")[0]["n"] == 1


def test_32_workers_with_the_same_valid_permit_send_once(rig):
    job, upe = rig.job(), rig.upe()
    permit = upe.authorize(job).permit
    barrier = threading.Barrier(WORKERS)

    def race(_n):
        barrier.wait(60)
        try:
            return upe.dispatch(job, permit, rig.provider).status
        except Exception as exc:  # noqa: BLE001 - the refusal type is checked below
            return type(exc).__name__
    with ThreadPoolExecutor(WORKERS) as pool:
        got = list(pool.map(race, range(WORKERS)))
    assert got.count("ACCEPTED") == 1 and len(rig.provider.sent) == 1, got
    assert set(got) <= {"ACCEPTED", "HOLD", "DuplicateDispatchError", "CoreOSError"}, got
