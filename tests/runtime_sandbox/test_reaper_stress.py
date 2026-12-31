"""400 real child processes: the two-stage reaper kills and collects every one, and leaves 0 zombies."""
from __future__ import annotations

import os
import shutil
import subprocess
import time

from core_os.runtime.reaper import OsProcessHandle, TwoStageReaper

N = 400
SLEEP = shutil.which("sleep") or "/bin/sleep"


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def _zombie(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as f:
            return f.read().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return False  # gone from the process table: collected


def test_400_children_are_killed_and_reaped_with_zero_zombies():
    procs = [subprocess.Popen([SLEEP, "120"]) for _ in range(N)]
    clock, reaper = Clock(), None
    try:
        reaper = TwoStageReaper(clock=clock)
        for i, p in enumerate(procs):
            reaper.register(f"job-{i}", OsProcessHandle(p.pid))
        clock.t += 300  # past every deadline: hard kill
        reaper.tick()
        deadline = time.monotonic() + 60
        while reaper.active() and time.monotonic() < deadline:
            time.sleep(0.02)
            reaper.tick()
        assert reaper.active() == []
        alive = [p.pid for p in procs if _alive(p.pid)]
        zombies = [p.pid for p in procs if _zombie(p.pid)]
        assert (len(procs) - len(alive), alive, zombies) == (N, [], [])
    finally:
        for p in procs:
            if _alive(p.pid) or _zombie(p.pid):
                p.kill()
                p.wait()
            p.poll()


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return not _zombie(pid)
