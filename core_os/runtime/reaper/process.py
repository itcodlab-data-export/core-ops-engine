"""Process handles for the reaper. The reaper only talks to the ProcessHandle protocol, so
tests drive it with fakes and production with OsProcessHandle (POSIX signals, no subprocess)."""
from __future__ import annotations

import os
import signal
from typing import Protocol


class ProcessHandle(Protocol):
    pid: int

    def alive(self) -> bool: ...          # running (a zombie is not alive)
    def terminate(self) -> None: ...      # polite stop (SIGTERM)
    def kill(self) -> None: ...           # forced stop (SIGKILL)
    def reap(self) -> bool: ...           # collect exit status; True once nothing is left
    def children(self) -> list["ProcessHandle"]: ...


def _proc_state(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return None


class OsProcessHandle:
    """A real process by pid. Linux /proc is used for child discovery and zombie detection."""

    def __init__(self, pid: int) -> None:
        if pid <= 1:
            raise ValueError("refusing to manage pid <= 1")
        self.pid = pid

    def __repr__(self) -> str:
        return f"OsProcessHandle(pid={self.pid})"

    def alive(self) -> bool:
        try:
            os.kill(self.pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return _proc_state(self.pid) not in ("Z", "X")

    def _signal(self, sig: int) -> None:
        try:
            os.kill(self.pid, sig)
        except ProcessLookupError:
            pass

    def terminate(self) -> None:
        self._signal(signal.SIGTERM)

    def kill(self) -> None:
        self._signal(signal.SIGKILL)

    def reap(self) -> bool:
        try:
            pid, _ = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:  # not our child (init reaps it) or already reaped
            return not self.alive()
        # 0 = still our child and not collected yet. Checking alive() here would race: the child can turn into a
        # zombie between the two calls, and a zombie reads "not alive" while it is still in the process table.
        return pid == self.pid

    def children(self) -> list["OsProcessHandle"]:
        found: list[OsProcessHandle] = []
        try:
            tids = os.listdir(f"/proc/{self.pid}/task")
        except OSError:
            return found
        for tid in tids:
            try:
                with open(f"/proc/{self.pid}/task/{tid}/children", encoding="ascii") as fh:
                    found.extend(OsProcessHandle(int(p)) for p in fh.read().split() if int(p) > 1)
            except (OSError, ValueError):
                continue
        return found
