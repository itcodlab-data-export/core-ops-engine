"""Gate 3: an unknown outcome is never sent again, a login flood locks only its author, and the reaper leaves nothing."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from core_os import mbc, upe as upe_mod
from core_os.db_repositories.api_bridge import create_control_app
from core_os.errors import BlindRetryRefused, ProviderChallenge
from core_os.inbound import InboundProcessor
from core_os.runtime.reaper import (EXITED, FLUSH_FAILED, HARD_KILL, SOFT_FLUSH, OsProcessHandle, TwoStageReaper)
from core_os.runtime.sandbox.workspace import PREFIX, EphemeralWorkspace
from tests import helpers
from tests.db_repositories_integration.test_auth_lockout import OPERATOR, call, env
from tests.runtime_sandbox.helpers import FakeClock, FakeProc
from tests.test_core007_inbound_outbox import KEY as INBOUND_KEY, ev

from .support import WORKERS

SLEEP = shutil.which("sleep") or "/bin/sleep"


class WorkerDied(BaseException):
    """The worker process is gone: no except clause of the sender runs."""


class Counting:
    def __init__(self, fail) -> None:
        self.calls, self.fail = 0, fail

    def send(self, job, key):
        self.calls += 1
        raise self.fail


# ---------------- unknown outcome ----------------
def blind_retries(rig, job, permit, provider) -> None:
    """Everything that could send a second time, 32 workers at once."""
    def again(n):
        try:
            if n % 3 == 0:
                return upe_mod.retry(rig.db, job.job_id)
            if n % 3 == 1:
                return mbc.claim_batch(rig.db, f"w{n}", 5, used_cu_hours=1.0) != []
            return rig.upe().dispatch(job, permit, provider).status == "ACCEPTED"
        except Exception as exc:  # noqa: BLE001 - any refusal is fine, a second send is not
            return type(exc).__name__
    with ThreadPoolExecutor(WORKERS) as pool:
        got = list(pool.map(again, range(WORKERS)))
    assert True not in got and "BlindRetryRefused" in got


@pytest.mark.parametrize("fail", [TimeoutError("read timed out"), ConnectionResetError("reset"), OSError("no route"),
                                  ProviderChallenge("429")], ids=lambda e: type(e).__name__)
def test_a_network_failure_mid_send_goes_to_reconciliation_and_is_never_retried(rig, fail):
    job, upe, provider = rig.job(), rig.upe(), Counting(fail)
    permit = upe.authorize(job).permit
    result = upe.dispatch(job, permit, provider)
    assert result.status == "RECONCILIATION_REQUIRED" and rig.state() == "RECONCILIATION_REQUIRED"
    steps = [(r["from_state"], r["to_state"]) for r in rig.sql("SELECT * FROM execution_ledger ORDER BY entry_id")]
    assert steps[-2:] == [("DISPATCHING", "UNKNOWN"), ("UNKNOWN", "RECONCILIATION_REQUIRED")]
    blind_retries(rig, job, permit, provider)
    assert provider.calls == 1 and rig.state() == "RECONCILIATION_REQUIRED"


def test_a_worker_crash_mid_send_is_reaped_to_reconciliation(rig):
    job, upe, provider = rig.job(), rig.upe(), Counting(WorkerDied())
    permit = upe.authorize(job).permit
    with pytest.raises(WorkerDied):
        upe.dispatch(job, permit, provider)
    assert rig.state() == "DISPATCHING"  # nobody was left to record anything
    with pytest.raises(BlindRetryRefused):
        upe_mod.retry(rig.db, "job-1")
    helpers.expire_lease(rig.db, "job-1")
    assert mbc.claim_batch(rig.db, "w2", 5, used_cu_hours=1.0) == []
    assert mbc.reap_expired_dispatches(rig.db) == ["job-1"] and mbc.reap_expired_dispatches(rig.db) == []
    blind_retries(rig, job, permit, provider)
    assert provider.calls == 1 and rig.state() == "RECONCILIATION_REQUIRED"
    helpers.make_job(rig.db, 2)  # the account also waits until the outcome is settled
    assert rig.attempt(rig.claim(2))[0] == "HOLD" and rig.provider.sent == []


@pytest.mark.parametrize("kind,state", [("provider_sent", "CONFIRMED"), ("provider_not_sent", "ABORTED")])
def test_only_a_signed_sent_check_settles_it(rig, kind, state):
    job, upe = rig.job(), rig.upe()
    upe.dispatch(job, upe.authorize(job).permit, Counting(TimeoutError()))
    inbound = InboundProcessor(rig.db, INBOUND_KEY)
    for forged in (ev("f1", kind, "provider_sent_check", {"job_id": "job-1"}, key=b"x" * 32),
                   ev("f2", kind, "operator", {"job_id": "job-1"}), {**ev("f3", kind, "provider_sent_check", {"job_id": "job-9"}), "payload": {"job_id": "job-1"}}):
        with pytest.raises(Exception, match="signature|not allowed"):
            inbound.process(forged)
    assert rig.state() == "RECONCILIATION_REQUIRED"
    assert inbound.process(ev("e1", kind, "provider_sent_check", {"job_id": "job-1"})).action == state.lower()
    assert rig.state() == state
    with pytest.raises(BlindRetryRefused):
        upe_mod.retry(rig.db, "job-1")


# ---------------- login flood ----------------
def test_1000_bad_logins_against_a_lock_a_and_leave_b_and_admin_working(conns, system, db):
    app = create_control_app(env(db))
    admin, attacked = "test-admin-" + "x" * 32, "operator-a-stolen-guess-" + "a" * 20
    statuses = []
    for i in range(1000):
        statuses.append(call(app, attacked, peer=f"198.51.100.{i % 8 + 1}"))
        if i % 250 == 249:  # in the middle of the flood, even from the attacker's own address
            assert call(app, OPERATOR, peer="198.51.100.1") == call(app, admin, peer="198.51.100.1") == 200
    assert statuses[:10] == [401] * 10 and set(statuses[10:]) == {429}
    assert call(app, attacked, peer="203.0.113.77") == 429  # A's fingerprint stays locked from a fresh address
    assert call(app, OPERATOR, peer="203.0.113.78") == call(app, admin, peer="203.0.113.79") == 200
    with db.session() as conn:
        locked = conn.execute("SELECT count(*) AS n FROM auth_lockout_buckets WHERE bucket_kind = 'operator' "
                              "AND locked_until > now()").fetchone()["n"]
        total = conn.execute("SELECT max(failures) AS n FROM auth_lockout_buckets").fetchone()["n"]
    assert locked == 1 and total == 10  # refused calls cost no write: the flood cannot grow the table


# ---------------- reaper ----------------
def kinds(events):
    return [e.kind for e in events]


def test_state_is_flushed_before_the_kill_even_when_the_soft_tick_was_missed():
    """The supervisor was suspended from before 270 s until after 300 s, so its first tick is already the hard one."""
    clock, log = FakeClock(0.0), []
    reaper, proc = TwoStageReaper(clock=clock), FakeProc(101, log=log)
    reaper.register("job", proc, flush=lambda task: log.append(("flush", proc.alive())))
    clock.advance(301)
    assert kinds(reaper.tick()) == [SOFT_FLUSH, HARD_KILL]
    assert log[0] == ("flush", True) and log[1] == ("term", 101) and reaper.active() == []


def test_a_hanging_flush_cannot_keep_a_process_alive():
    release, clock = threading.Event(), FakeClock(0.0)
    reaper = TwoStageReaper(clock=clock, flush_limit_s=0.05)
    hung, other = FakeProc(1), FakeProc(2)
    reaper.register("hung", hung, flush=lambda task: release.wait(30))
    reaper.register("other", other, flush=lambda task: None)
    clock.advance(270)
    began = time.monotonic()
    assert sorted(kinds(reaper.tick())) == [FLUSH_FAILED, SOFT_FLUSH] and time.monotonic() - began < 5
    clock.advance(30)
    assert kinds(reaper.tick()) == [HARD_KILL, HARD_KILL] and not hung.alive() and reaper.active() == []
    release.set()


def leftovers() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob(PREFIX + "*")}


def stat_state(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()[0]
    except OSError:
        return None


def test_60_timeout_and_crash_cycles_leave_no_zombie_and_no_workspace():
    before, pids = leftovers(), []
    for cycle in range(60):
        clock, order = FakeClock(0.0), []
        reaper = TwoStageReaper(clock=clock)
        with pytest.raises(WorkerDied), EphemeralWorkspace() as ws:
            (ws / "session.json").write_text("state")
            os.chmod(ws / "session.json", 0o000)
            # a parent with a child of its own, so orphans are part of every cycle
            proc = subprocess.Popen(["/bin/sh", "-c", f"{SLEEP} 120 & wait"])
            pids.append(proc.pid)
            handle = OsProcessHandle(proc.pid)
            deadline = time.monotonic() + 10
            while not handle.children() and time.monotonic() < deadline:
                time.sleep(0.002)
            pids += [child.pid for child in handle.children()]
            reaper.register("job", handle, flush=lambda task, h=handle: order.append(h.alive()))
            clock.advance(270 if cycle % 3 else 300)
            events = kinds(reaper.tick())
            if cycle % 3 == 1:  # crash between the two stages
                for child in handle.children():
                    child.kill()
                handle.kill()
                while handle.alive():
                    time.sleep(0.001)
            clock.advance(30)
            while reaper.active() and time.monotonic() < deadline:
                events += kinds(reaper.tick())
                time.sleep(0.001)
            proc.returncode = proc.returncode if proc.returncode is not None else -9  # collected by the reaper
            assert order == [True] and events[0] == SOFT_FLUSH and events[-1] == (EXITED if cycle % 3 == 1 else HARD_KILL)
            raise WorkerDied
    deadline = time.monotonic() + 10  # an orphan is collected by init, not by us
    while any(stat_state(p) not in (None, "Z") for p in pids) and time.monotonic() < deadline:
        time.sleep(0.01)
    ours = [p for p in pids[::2] if stat_state(p) is not None]
    running = [p for p in pids if stat_state(p) not in (None, "Z")]
    assert len(pids) == 120 and (ours, running) == ([], []) and leftovers() == before
