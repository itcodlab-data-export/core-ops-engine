"""CORE-020 Part B, WB: Central Worker Brain task dispatcher.

WB routes internal tasks (research intake, dev ledger writes, queue preparation) to registered
handlers. It never performs an outbound action itself: a handler that wants one must enqueue
into the MBC queue, and only core_os/upe.py may dispatch it. Before a task runs, WB checks that
its kind is registered, its channel is active and its action is allowed by policy (fail closed).
A handler error marks the task FAILED once; WB never retries blindly.
"""
from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .core_rules import CoreRules
from .errors import ChannelUnavailableError, TaskRejected, sanitize

DONE, FAILED, HELD = "DONE", "FAILED", "HELD"
MAX_QUEUE = 1000


@dataclass(frozen=True)
class Task:
    task_id: str
    kind: str
    channel: str | None = None
    action: str | None = None
    payload: Mapping[str, Any] = field(default_factory=dict)
    priority: int = 5  # 0 = most urgent, 9 = least


@dataclass(frozen=True)
class TaskResult:
    task_id: str
    status: str
    detail: str = ""
    output: Any = None


Handler = Callable[[Task], Any]


class WorkerBrain:
    def __init__(self, rules: CoreRules, max_queue: int = MAX_QUEUE) -> None:
        self._rules = rules
        self._handlers: dict[str, Handler] = {}
        self._queue: list[tuple[int, int, Task]] = []
        self._seen: set[str] = set()
        self._order = itertools.count()
        self._max_queue = max_queue
        self.results: list[TaskResult] = []

    def register(self, kind: str, handler: Handler) -> None:
        if not kind or kind in self._handlers:
            raise TaskRejected(f"handler kind {sanitize(kind, 40)} empty or already registered")
        self._handlers[kind] = handler

    def _check(self, task: Task) -> None:
        if task.kind not in self._handlers:
            raise TaskRejected(f"no handler for kind {sanitize(task.kind, 40)}")
        if not 0 <= task.priority <= 9:
            raise TaskRejected("priority outside 0..9")
        if task.channel is not None:
            self._rules.require_active(task.channel)
            if task.action is not None and not self._rules.allows(task.channel, task.action):
                raise TaskRejected(f"action not allowed on channel {sanitize(task.channel, 40)}")
        elif task.action is not None:
            raise TaskRejected("an action needs a channel")

    def submit(self, task: Task) -> None:
        """Validate and queue. Duplicate task ids and a full queue are refused."""
        if task.task_id in self._seen:
            raise TaskRejected(f"duplicate task {sanitize(task.task_id, 64)}")
        if len(self._queue) >= self._max_queue:
            raise TaskRejected("queue full")
        try:
            self._check(task)
        except ChannelUnavailableError as exc:
            raise TaskRejected(str(exc)) from None
        self._seen.add(task.task_id)
        heapq.heappush(self._queue, (task.priority, next(self._order), task))

    def pending(self) -> int:
        return len(self._queue)

    def run_once(self) -> TaskResult | None:
        """Run the most urgent task. The channel is re-checked at run time (it may be frozen now)."""
        if not self._queue:
            return None
        _, _, task = heapq.heappop(self._queue)
        try:
            self._check(task)
        except (TaskRejected, ChannelUnavailableError) as exc:
            return self._done(TaskResult(task.task_id, HELD, sanitize(str(exc))))
        try:
            output = self._handlers[task.kind](task)
        except Exception as exc:  # noqa: BLE001 - any handler error = FAILED, never a retry
            return self._done(TaskResult(task.task_id, FAILED, sanitize(type(exc).__name__)))
        return self._done(TaskResult(task.task_id, DONE, output=output))

    def drain(self, limit: int = 100) -> list[TaskResult]:
        out = []
        while len(out) < limit and (res := self.run_once()) is not None:
            out.append(res)
        return out

    def _done(self, result: TaskResult) -> TaskResult:
        self.results.append(result)
        return result
