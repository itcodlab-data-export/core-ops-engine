"""Two-stage task reaper (CORE-016).

    t >= 270 s  soft deadline: call the task's flush hook once (save state, stop cleanly)
    t >= 300 s  hard deadline: snapshot the process tree, SIGTERM then SIGKILL every live
                process in it, then reap zombies and orphans

Deadlines run on a monotonic clock from registration. They are fixed run limits and have
nothing to do with the 15 min HITL approval TTL: no approval can extend a run, and the hard
deadline can never be set above 300 s. A flush hook that raises or hangs does not delay the
hard stage: it runs in its own thread and is given up after flush_limit_s. If the first look at a
task comes after the hard deadline (the supervisor was suspended), the flush still runs first. Children are captured before the parent is killed, so orphans are not lost.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .process import ProcessHandle

SOFT_DEADLINE_S = 270.0
HARD_DEADLINE_S = 300.0
MAX_HARD_DEADLINE_S = 300.0
FLUSH_LIMIT_S = 10.0

EXITED, SOFT_FLUSH, FLUSH_FAILED, HARD_KILL, ORPHAN_KILLED = (
    "EXITED", "SOFT_FLUSH", "FLUSH_FAILED", "HARD_KILL", "ORPHAN_KILLED")


@dataclass(frozen=True)
class ReapEvent:
    task_id: str
    kind: str
    pid: int


@dataclass
class _Tracked:
    task_id: str
    handle: ProcessHandle
    flush: Callable[[str], None] | None
    started: float
    flushed: bool = False
    pending: list[ProcessHandle] = field(default_factory=list)  # killed, not yet reaped


def _tree(handle: ProcessHandle) -> list[ProcessHandle]:
    """Descendants first, root last, captured before anything is signalled."""
    out: list[ProcessHandle] = []
    seen: set[int] = set()

    def walk(h: ProcessHandle) -> None:
        if h.pid in seen:
            return
        seen.add(h.pid)
        try:
            kids = list(h.children())
        except Exception:
            kids = []
        for k in kids:
            walk(k)
        out.append(h)

    walk(handle)
    return out


class TwoStageReaper:
    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 soft_s: float = SOFT_DEADLINE_S, hard_s: float = HARD_DEADLINE_S,
                 flush_limit_s: float = FLUSH_LIMIT_S) -> None:
        if not 0 < soft_s < hard_s <= MAX_HARD_DEADLINE_S:
            raise ValueError("deadlines must satisfy 0 < soft < hard <= 300 s")
        if not 0 < flush_limit_s <= hard_s - soft_s:
            raise ValueError("the flush limit must fit between the two deadlines")
        self._clock = clock
        self.soft_s = soft_s
        self.hard_s = hard_s
        self.flush_limit_s = flush_limit_s
        self._tasks: dict[str, _Tracked] = {}

    def register(self, task_id: str, handle: ProcessHandle,
                 flush: Callable[[str], None] | None = None) -> None:
        if task_id in self._tasks:
            raise ValueError("task already registered")
        self._tasks[task_id] = _Tracked(task_id, handle, flush, self._clock())

    def active(self) -> list[str]:
        return sorted(self._tasks)

    def tick(self) -> list[ReapEvent]:
        events: list[ReapEvent] = []
        now = self._clock()
        for t in list(self._tasks.values()):
            elapsed = now - t.started
            if t.pending:
                self._reap_pending(t, events)
            elif not t.handle.alive():
                t.handle.reap()
                events.append(ReapEvent(t.task_id, EXITED, t.handle.pid))
                self._tasks.pop(t.task_id, None)
            elif elapsed >= self.hard_s:
                if t.flush is not None and not t.flushed:
                    t.flushed = True
                    events.append(self._soft_flush(t))
                self._hard_stop(t, events)
            elif elapsed >= self.soft_s and not t.flushed:
                t.flushed = True
                events.append(self._soft_flush(t))
        return events

    def _soft_flush(self, t: _Tracked) -> ReapEvent:
        if t.flush is None:
            return ReapEvent(t.task_id, SOFT_FLUSH, t.handle.pid)
        done: list[bool] = []

        def run() -> None:
            try:
                t.flush(t.task_id)  # type: ignore[misc]
                done.append(True)
            except Exception:  # noqa: BLE001 - reported as FLUSH_FAILED
                pass
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(self.flush_limit_s)
        return ReapEvent(t.task_id, SOFT_FLUSH if done else FLUSH_FAILED, t.handle.pid)

    def _hard_stop(self, t: _Tracked, events: list[ReapEvent]) -> None:
        tree = _tree(t.handle)
        for h in tree:
            if h.alive():
                h.terminate()
        for h in tree:
            if h.alive():
                h.kill()
            kind = HARD_KILL if h is t.handle else ORPHAN_KILLED
            events.append(ReapEvent(t.task_id, kind, h.pid))
        t.pending = tree
        self._reap_pending(t, events)

    def _reap_pending(self, t: _Tracked, events: list[ReapEvent]) -> None:
        left = []
        for h in t.pending:
            if h.alive():
                h.kill()
            if not h.reap():
                left.append(h)
        t.pending = left
        if not left:
            self._tasks.pop(t.task_id, None)
