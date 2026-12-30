"""Transactional outbox + idempotent consumer dispatcher with bounded retries and a DLQ.

The writer side never half-writes: `commit(drafts)` validates every draft first, then appends
all of them in one step, so a caller that swaps its own state right before `commit` gets
"state change + outbox rows" together or not at all. Drafts are deduplicated by `dedup_key`.

The dispatcher delivers PENDING messages in id order to one consumer per topic. A consumer
that raises is retried on later runs; after `max_attempts` the message goes to the DLQ with
the error class name only (never the error text, which could hold a secret).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

TOPICS = ("suppression_push", "prospect_lock_release", "sequence_stop", "account_hold", "execution_reconciled")
PENDING, DONE, DLQ = "PENDING", "DONE", "DLQ"
MAX_ATTEMPTS = 5


@dataclass(frozen=True)
class Draft:
    topic: str
    payload: Mapping[str, Any]
    dedup_key: str


@dataclass
class OutboxMessage:
    id: int
    topic: str
    payload: dict
    dedup_key: str
    status: str = PENDING
    attempts: int = 0
    last_error: str | None = None


@dataclass(frozen=True)
class DispatchReport:
    delivered: tuple[int, ...] = ()
    retried: tuple[int, ...] = ()
    dead_lettered: tuple[int, ...] = ()


def validate_draft(d: Draft) -> None:
    if d.topic not in TOPICS:
        raise ValueError(f"unknown outbox topic {d.topic!r}")
    if not isinstance(d.dedup_key, str) or not d.dedup_key:
        raise ValueError("outbox draft needs a dedup_key")
    try:
        json.dumps(dict(d.payload), sort_keys=True)
    except (TypeError, ValueError):
        raise ValueError("outbox payload must be plain JSON") from None


@dataclass
class OutboxStore:
    messages: dict[int, OutboxMessage] = field(default_factory=dict)
    by_key: dict[str, int] = field(default_factory=dict)
    next_id: int = 1

    def commit(self, drafts: Iterable[Draft]) -> list[int]:
        drafts = list(drafts)
        for d in drafts:
            validate_draft(d)
        ids = []
        for d in drafts:  # nothing below can fail: the whole batch lands together
            if d.dedup_key in self.by_key:
                ids.append(self.by_key[d.dedup_key])
                continue
            msg = OutboxMessage(self.next_id, d.topic, json.loads(json.dumps(dict(d.payload))), d.dedup_key)
            self.messages[msg.id] = msg
            self.by_key[d.dedup_key] = msg.id
            self.next_id += 1
            ids.append(msg.id)
        return ids

    def with_status(self, status: str) -> list[OutboxMessage]:
        return [m for _, m in sorted(self.messages.items()) if m.status == status]

    def requeue(self, msg_id: int) -> bool:
        msg = self.messages.get(msg_id)
        if msg is None or msg.status != DLQ:
            return False
        msg.status, msg.attempts, msg.last_error = PENDING, 0, None
        return True


class IdempotentConsumer:
    """Wraps a handler so a message delivered twice is applied once (keyed by dedup_key)."""

    def __init__(self, handler: Callable[[OutboxMessage], None]) -> None:
        self._handler = handler
        self.applied: set[str] = set()

    def __call__(self, msg: OutboxMessage) -> None:
        if msg.dedup_key in self.applied:
            return
        self._handler(msg)
        self.applied.add(msg.dedup_key)


class SuppressionMirror:
    """Downstream (EAC-side) mirror: accepts only a higher suppression_version (monotonic)."""

    def __init__(self) -> None:
        self.version = 0
        self.contacts: set[str] = set()
        self.stale_rejected = 0

    def __call__(self, msg: OutboxMessage) -> None:
        v = int(msg.payload["suppression_version"])
        self.contacts.add(str(msg.payload["contact_hmac"]))
        if v <= self.version:
            self.stale_rejected += 1
            return
        self.version = v


class OutboxDispatcher:
    def __init__(self, store: OutboxStore, consumers: Mapping[str, Callable[[OutboxMessage], None]],
                 max_attempts: int = MAX_ATTEMPTS) -> None:
        if not 1 <= max_attempts <= 20:
            raise ValueError("max_attempts must be 1..20")
        self.store = store
        self.consumers = dict(consumers)
        self.max_attempts = max_attempts

    def run_once(self, limit: int = 200) -> DispatchReport:
        delivered, retried, dead = [], [], []
        for msg in self.store.with_status(PENDING)[:limit]:
            consumer = self.consumers.get(msg.topic)
            msg.attempts += 1
            try:
                if consumer is None:
                    raise LookupError("no consumer for topic")
                consumer(msg)
            except Exception as exc:
                msg.last_error = type(exc).__name__
                if msg.attempts >= self.max_attempts:
                    msg.status = DLQ
                    dead.append(msg.id)
                else:
                    retried.append(msg.id)
                continue
            msg.status, msg.last_error = DONE, None
            delivered.append(msg.id)
        return DispatchReport(tuple(delivered), tuple(retried), tuple(dead))
