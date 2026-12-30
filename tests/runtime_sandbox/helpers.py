"""Shared fakes for the runtime sandbox / reaper tests. Fully deterministic: no network,
no real waiting; keys are random per test run and never written anywhere."""
from __future__ import annotations

import os

from core_os.secret_broker import KeyRing


def make_ring() -> KeyRing:
    return KeyRing({1: os.urandom(32)})


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeProc:
    """A process stand-in. `on_term`: does SIGTERM stop it. `reap_after`: reap() calls that
    fail before the exit status can be collected."""

    def __init__(self, pid: int, children=None, on_term: bool = True, reap_after: int = 0,
                 log: list | None = None, children_error: bool = False) -> None:
        self.pid = pid
        self._children = list(children or [])
        self.on_term = on_term
        self.reap_after = reap_after
        self.running = True
        self.zombie = False
        self.log = log if log is not None else []
        self.children_error = children_error

    def alive(self) -> bool:
        return self.running

    def _stop(self) -> None:
        self.running = False
        self.zombie = True

    def terminate(self) -> None:
        self.log.append(("term", self.pid))
        if self.on_term:
            self._stop()

    def kill(self) -> None:
        self.log.append(("kill", self.pid))
        self._stop()

    def exit_now(self) -> None:
        self._stop()

    def reap(self) -> bool:
        if self.running:
            return False
        if self.reap_after > 0:
            self.reap_after -= 1
            return False
        self.zombie = False
        return True

    def children(self):
        if self.children_error:
            raise RuntimeError("cannot list children")
        return list(self._children)
