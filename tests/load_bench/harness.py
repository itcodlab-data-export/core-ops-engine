"""Measuring tools for the load suites: metered database sessions, a start line for threads, Neon compute maths."""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Callable, Iterable, Iterator, TypeVar

import psycopg

from core_os.db import Database

T = TypeVar("T")


class MeteredDatabase(Database):
    """Counts open sessions and how long each one is held."""

    def __init__(self, source: Database) -> None:
        super().__init__(source._dsn)
        self._guard = threading.Lock()
        self.open_now = 0
        self.held_s: list[float] = []

    @contextmanager
    def session(self) -> Iterator[psycopg.Connection]:
        start = time.perf_counter()
        with self._guard:
            self.open_now += 1
        try:
            with super().session() as conn:
                yield conn
        finally:
            with self._guard:
                self.open_now -= 1
                self.held_s.append(time.perf_counter() - start)


class NoOpenSession:
    """Wraps an external client (provider or EAC): every call checks that no database session is open."""

    def __init__(self, db: MeteredDatabase, target: object) -> None:
        self._db, self._target, self.calls, self.violations = db, target, 0, 0

    def __getattr__(self, name: str):
        fn = getattr(self._target, name)
        if not callable(fn):
            return fn

        def call(*args, **kwargs):
            self.calls += 1
            self.violations += self._db.open_now > 0
            return fn(*args, **kwargs)
        return call


def race(tasks: Iterable[Callable[[], T]]) -> list[T | Exception]:
    """Runs every task in its own thread, released at the same moment. Exceptions are returned, not raised."""
    tasks = list(tasks)
    line, out = threading.Barrier(len(tasks)), [None] * len(tasks)

    def run(i: int, task: Callable[[], T]) -> None:
        line.wait()
        try:
            out[i] = task()
        except Exception as exc:  # noqa: BLE001 - the suites assert on the exact type
            out[i] = exc
    threads = [threading.Thread(target=run, args=(i, t)) for i, t in enumerate(tasks)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not any(t.is_alive() for t in threads), "a worker is stuck"
    return out  # type: ignore[return-value]


# Neon Free: 0.25 CU is the smallest compute, and it suspends after 5 idle minutes (fixed on Free).
MIN_CU, SUSPEND_AFTER_S, DAYS = 0.25, 300.0, 31


def monthly_cu_hours(starts_per_day: Iterable[float], busy_s: float, *, cu: float = MIN_CU) -> float:
    """Virtual month: each run wakes the compute, keeps it busy, and it stays up until 5 idle minutes have passed."""
    starts = sorted(d * 86_400 + s for d in range(DAYS) for s in starts_per_day)
    active = 0.0
    up_until = float("-inf")
    for at in starts:
        end = at + busy_s + SUSPEND_AFTER_S
        active += end - max(at, up_until) if end > up_until else 0.0
        up_until = max(up_until, end)
    return active / 3600 * cu


def every(seconds: float, *, from_hour: float = 0, to_hour: float = 24) -> list[float]:
    out, t = [], from_hour * 3600
    while t < to_hour * 3600:
        out.append(t)
        t += seconds
    return out
