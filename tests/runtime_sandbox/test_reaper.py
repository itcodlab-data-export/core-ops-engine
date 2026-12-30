"""CORE-016: two-stage reaper (270 s soft flush, 300 s hard kill) on a fake clock."""
from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from core_os.runtime.reaper import (EXITED, FLUSH_FAILED, HARD_DEADLINE_S, HARD_KILL, MAX_HARD_DEADLINE_S,
                                    ORPHAN_KILLED, SOFT_DEADLINE_S, SOFT_FLUSH, OsProcessHandle, TwoStageReaper)

from .helpers import FakeClock, FakeProc

HITL_APPROVAL_TTL_S = 15 * 60  # the approval TTL used elsewhere; must never act as a run limit


def _kinds(events):
    return [e.kind for e in events]


def test_default_deadlines_are_270_and_300():
    r = TwoStageReaper(clock=FakeClock())
    assert (SOFT_DEADLINE_S, HARD_DEADLINE_S, MAX_HARD_DEADLINE_S) == (270, 300, 300)
    assert (r.soft_s, r.hard_s) == (270, 300)


@pytest.mark.parametrize("soft,hard", [(270, HITL_APPROVAL_TTL_S), (300, 300), (310, 300), (0, 300),
                                       (-1, 300), (270, 301)])
def test_bad_deadlines_rejected_and_hitl_ttl_cannot_be_a_run_limit(soft, hard):
    with pytest.raises(ValueError):
        TwoStageReaper(clock=FakeClock(), soft_s=soft, hard_s=hard)


def test_soft_then_hard_timeline():
    clock, flushed = FakeClock(0.0), []  # binary-exact steps: no float drift at the boundaries
    r = TwoStageReaper(clock=clock)
    p = FakeProc(101, on_term=True)
    r.register("job-1", p, flush=flushed.append)
    clock.advance(269.5)
    assert r.tick() == [] and flushed == []
    clock.advance(0.5)  # exactly 270 s
    assert _kinds(r.tick()) == [SOFT_FLUSH] and flushed == ["job-1"]
    clock.advance(29.75)  # 299.75 s: flushed once only, still running
    assert r.tick() == [] and flushed == ["job-1"] and p.alive()
    clock.advance(0.25)  # exactly 300 s
    events = r.tick()
    assert _kinds(events) == [HARD_KILL] and events[0].pid == 101
    assert p.log == [("term", 101)] and not p.alive() and not p.zombie
    assert r.active() == []


def test_hard_stage_kills_when_sigterm_is_ignored():
    clock = FakeClock()
    r = TwoStageReaper(clock=clock)
    p = FakeProc(7, on_term=False)
    r.register("stubborn", p)
    clock.advance(300)
    assert _kinds(r.tick()) == [HARD_KILL]
    assert p.log == [("term", 7), ("kill", 7)] and not p.zombie and r.active() == []


def test_normal_exit_before_deadline_is_reaped_without_flush():
    clock, flushed = FakeClock(), []
    r = TwoStageReaper(clock=clock)
    p = FakeProc(5)
    r.register("quick", p, flush=flushed.append)
    clock.advance(100)
    p.exit_now()
    assert _kinds(r.tick()) == [EXITED] and not p.zombie and flushed == [] and p.log == []
    assert r.active() == []


def test_failing_flush_does_not_delay_hard_stage():
    clock = FakeClock()
    r = TwoStageReaper(clock=clock)
    p = FakeProc(9)

    def flush(task_id):
        raise RuntimeError("flush crashed")

    r.register("job", p, flush=flush)
    clock.advance(270)
    assert _kinds(r.tick()) == [FLUSH_FAILED]
    clock.advance(30)
    assert _kinds(r.tick()) == [HARD_KILL] and not p.alive()


def test_slow_flush_cannot_extend_the_run():
    clock = FakeClock()
    r = TwoStageReaper(clock=clock)
    p = FakeProc(11)
    r.register("job", p, flush=lambda t: clock.advance(120))  # flush itself overruns 300 s
    clock.advance(270)
    assert _kinds(r.tick()) == [SOFT_FLUSH]
    assert _kinds(r.tick()) == [HARD_KILL]  # 390 s now: killed on the very next tick


def test_process_tree_is_captured_and_killed_children_first():
    clock, log = FakeClock(), []
    grandchild = FakeProc(30, log=log, on_term=False)
    child = FakeProc(20, children=[grandchild], log=log)
    root = FakeProc(10, children=[child], log=log)
    r = TwoStageReaper(clock=clock)
    r.register("tree", root)
    clock.advance(300)
    events = r.tick()
    assert [(e.kind, e.pid) for e in events] == [(ORPHAN_KILLED, 30), (ORPHAN_KILLED, 20), (HARD_KILL, 10)]
    assert log == [("term", 30), ("term", 20), ("term", 10), ("kill", 30)]
    assert not any(p.alive() or p.zombie for p in (root, child, grandchild))
    assert r.active() == []


def test_already_dead_children_are_still_reaped():
    clock = FakeClock()
    zombie_child = FakeProc(21)
    zombie_child.exit_now()
    root = FakeProc(12, children=[zombie_child])
    r = TwoStageReaper(clock=clock)
    r.register("tree", root)
    clock.advance(300)
    r.tick()
    assert not zombie_child.zombie and ("term", 21) not in zombie_child.log


def test_unreaped_processes_stay_tracked_until_collected():
    clock = FakeClock()
    p = FakeProc(13, reap_after=2)
    r = TwoStageReaper(clock=clock)
    r.register("slow-reap", p)
    clock.advance(300)
    r.tick()
    assert r.active() == ["slow-reap"] and p.zombie
    r.tick()
    assert r.active() == ["slow-reap"]
    assert r.tick() == [] and r.active() == [] and not p.zombie


def test_child_listing_error_still_kills_root():
    clock = FakeClock()
    p = FakeProc(14, children_error=True)
    r = TwoStageReaper(clock=clock)
    r.register("job", p)
    clock.advance(300)
    assert _kinds(r.tick()) == [HARD_KILL] and not p.alive()


def test_independent_tasks_each_get_their_own_clock():
    clock = FakeClock()
    r = TwoStageReaper(clock=clock)
    a, b = FakeProc(1001), FakeProc(1002)
    r.register("a", a)
    clock.advance(200)
    r.register("b", b)
    clock.advance(100)  # a at 300 s, b at 100 s
    events = r.tick()
    assert [(e.task_id, e.kind) for e in events] == [("a", HARD_KILL)]
    assert b.alive() and r.active() == ["b"]


def test_duplicate_registration_refused():
    r = TwoStageReaper(clock=FakeClock())
    r.register("job", FakeProc(15))
    with pytest.raises(ValueError):
        r.register("job", FakeProc(16))


def test_os_handle_refuses_init_pid():
    with pytest.raises(ValueError):
        OsProcessHandle(1)


def test_real_child_process_is_killed_and_reaped():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    clock = FakeClock()
    r = TwoStageReaper(clock=clock)
    try:
        handle = OsProcessHandle(proc.pid)
        r.register("real", handle)
        assert handle.alive()
        clock.advance(300)
        assert _kinds(r.tick()) == [HARD_KILL]
        deadline = time.monotonic() + 10
        while r.active() and time.monotonic() < deadline:
            time.sleep(0.05)
            r.tick()
        assert r.active() == []
        assert not handle.alive()
        with pytest.raises(ProcessLookupError):  # reaped: no zombie left behind
            os.kill(proc.pid, 0)
    finally:
        if r.active():
            proc.kill()
            proc.wait()
        proc.poll()  # lets Popen see the exit the reaper already collected
