"""Graceful drain coordinator (CORE-018).

Maintenance or reconnect runs only once in_flight == 0. While draining no new
work is admitted. Waiting is bounded: past the timeout the maintenance step is
refused (DrainTimeoutError) and the in-flight work is left untouched.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Callable, Iterator, TypeVar

from ..errors import CoreOSError

T = TypeVar("T")
DEFAULT_DRAIN_TIMEOUT_S = 60.0


class DrainingError(CoreOSError):
    """New work refused: the gateway is draining or paused."""


class DrainTimeoutError(CoreOSError):
    """in_flight did not reach 0 within the drain timeout; maintenance refused."""

    def __init__(self, remaining: int) -> None:
        super().__init__(f"drain timed out with {remaining} request(s) still in flight")
        self.remaining = remaining


class DrainCoordinator:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._cond = threading.Condition()
        self._in_flight = 0
        self._draining = False
        self._clock = clock

    @property
    def in_flight(self) -> int:
        with self._cond:
            return self._in_flight

    @property
    def draining(self) -> bool:
        with self._cond:
            return self._draining

    @contextmanager
    def track(self) -> Iterator[None]:
        with self._cond:
            if self._draining:
                raise DrainingError("gateway draining: new work refused")
            self._in_flight += 1
        try:
            yield
        finally:
            with self._cond:
                self._in_flight -= 1
                self._cond.notify_all()

    def drain(self, timeout_s: float = DEFAULT_DRAIN_TIMEOUT_S) -> bool:
        """Stop admitting work and wait (bounded) for in_flight == 0. True when drained."""
        if timeout_s <= 0:
            raise ValueError("drain timeout must be positive")
        deadline = self._clock() + timeout_s
        with self._cond:
            self._draining = True
            while self._in_flight > 0:
                left = deadline - self._clock()
                if left <= 0:
                    return False
                self._cond.wait(left)
            return True

    def run_maintenance(self, fn: Callable[[], T], timeout_s: float = DEFAULT_DRAIN_TIMEOUT_S) -> T:
        """Drain, then run fn with in_flight == 0, then resume admitting work."""
        if not self.drain(timeout_s):
            remaining = self.in_flight
            self.resume()  # maintenance aborted; normal service continues untouched
            raise DrainTimeoutError(remaining)
        try:
            return fn()
        finally:
            self.resume()

    def resume(self) -> None:
        with self._cond:
            self._draining = False
