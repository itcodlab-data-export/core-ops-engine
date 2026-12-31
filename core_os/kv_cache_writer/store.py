"""Ports of the writer. No network client lives here: the caller injects one that satisfies KVStore."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Protocol


class KVStore(Protocol):
    """Any exception means "outcome unknown". The writer then reads again before it writes again."""

    def get(self, key: str) -> bytes | None: ...
    def put(self, key: str, value: bytes, expiration_ttl_s: int) -> None: ...


@dataclass(frozen=True)
class DeadLetter:
    """What was not published, and why. Holds no payload and no error text."""
    route: str
    generation_id: int
    digest: str
    reason: str
    attempts: int
    at_utc: str


DeadLetterSink = Callable[[DeadLetter], None]


def namespace_problem(namespace_id: object) -> str | None:
    """Same rule as apps/kv-cache-worker: 32 lower-case hex digits, and not one digit repeated."""
    if namespace_id is None or namespace_id == "":
        return "KV_NAMESPACE_ID_MISSING"
    if (not isinstance(namespace_id, str) or not re.fullmatch(r"[0-9a-f]{32}", namespace_id)
            or len(set(namespace_id)) == 1):
        return "KV_NAMESPACE_ID_INVALID"
    return None
