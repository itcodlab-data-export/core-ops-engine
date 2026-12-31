"""Dead-letter quarantine for work that failed downstream.

- Payloads are scrubbed before they are stored, so the DLQ never becomes a PII / secret store.
- Bounded: when full, `put` raises QuarantineFull. The caller stops taking new work; failures
  are never silently dropped.
- Idempotent by item id: a second failure of the same item bumps its count, keeps one entry.
- Replay-safe: a failure event delivered twice (same event_id) is counted once, and every
  record carries a stable record_id = SHA-256 of item id + first reason + scrubbed payload.
- `release` hands an item back once (requeue), with the reason trail kept for audit.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .errors import PayloadRejected, QuarantineFull
from .scrubber import scrub

_REASON = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")


@dataclass
class QuarantinedItem:
    item_id: str
    reason_code: str
    payload: Mapping[str, Any]
    failures: int = 1
    first_at: float = 0.0
    last_at: float = 0.0
    reasons: list[str] = field(default_factory=list)
    record_id: str = ""


class Quarantine:
    def __init__(self, clock: Callable[[], float], capacity: int = 10_000) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        self._clock, self.capacity = clock, capacity
        self._items: dict[str, QuarantinedItem] = {}
        self._released: set[str] = set()
        self._events: set[str] = set()
        self._lock = threading.Lock()

    def put(self, item_id: str, reason_code: str, payload: Mapping[str, Any],
            event_id: str | None = None) -> QuarantinedItem | None:
        """None only for a replayed event of an item that was already released."""
        if not isinstance(item_id, str) or not item_id:
            raise PayloadRejected("item_id", "required")
        if not isinstance(reason_code, str) or not _REASON.match(reason_code):
            raise PayloadRejected("reason_code", "lower-case code, no free text")
        now = self._clock()
        with self._lock:
            item = self._items.get(item_id)
            if event_id is not None and event_id in self._events:
                return item  # the same failure event replayed: no double count, no resurrection
            if item is not None:
                self._remember(event_id)
                item.failures += 1
                item.last_at, item.reason_code = now, reason_code
                item.reasons.append(reason_code)
                return item
            if len(self._items) >= self.capacity:
                raise QuarantineFull("dead-letter queue is full")
            clean = scrub(dict(payload))
            digest = hashlib.sha256(json.dumps([item_id, reason_code, clean], sort_keys=True, default=str)
                                    .encode()).hexdigest()
            item = QuarantinedItem(item_id, reason_code, clean, 1, now, now, [reason_code], digest)
            self._items[item_id] = item
            self._released.discard(item_id)
            self._remember(event_id)  # only once the record is really stored
            return item

    def _remember(self, event_id: str | None) -> None:
        if event_id is not None:
            self._events.add(event_id)

    def release(self, item_id: str) -> QuarantinedItem:
        with self._lock:
            item = self._items.pop(item_id, None)
            if item is None:
                raise KeyError("not quarantined")
            self._released.add(item_id)
            return item

    def __len__(self) -> int:
        return len(self._items)

    def items(self) -> list[QuarantinedItem]:
        with self._lock:
            return sorted(self._items.values(), key=lambda i: (i.first_at, i.item_id))
