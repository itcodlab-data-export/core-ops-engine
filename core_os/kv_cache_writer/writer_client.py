"""Publishes a snapshot: check, scrub, compare generation, write, read back, verify.

KV has no compare-and-set, so run ONE writer per namespace. The checks below stop an old snapshot from replacing a
newer one that is already visible; they cannot serialize two writers that act at the same moment.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .errors import SensitiveDataError, SnapshotError
from .pii_and_secret_scrubber import assert_clean
from .snapshot_schema import Snapshot, decode, parse_utc
from .store import DeadLetter, DeadLetterSink, KVStore, namespace_problem

MAX_ATTEMPTS = 5
MAX_CLOCK_SKEW = timedelta(seconds=60)

WRITTEN, UNCHANGED, NOT_CONFIGURED, BLOCKED, REJECTED, FAILED = (
    "WRITTEN", "UNCHANGED", "NOT_CONFIGURED", "BLOCKED", "REJECTED", "FAILED")


@dataclass(frozen=True)
class PublishResult:
    status: str
    reason: str = ""
    connected: bool = True  # False: no usable namespace or store, nothing was contacted
    attempts: int = 0
    dead_lettered: bool = False

    @property
    def ok(self) -> bool:
        return self.status in (WRITTEN, UNCHANGED)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CacheWriter:
    def __init__(self, store: KVStore | None, namespace_id: str | None, dead_letters: DeadLetterSink, *,
                 now: Callable[[], datetime] = _utc_now, sleep: Callable[[float], None] = time.sleep,
                 max_attempts: int = 3) -> None:
        if not 1 <= max_attempts <= MAX_ATTEMPTS:
            raise ValueError(f"max_attempts must be 1 to {MAX_ATTEMPTS}")
        self._store, self._dead_letters, self._now, self._sleep = store, dead_letters, now, sleep
        self._max_attempts = max_attempts
        self._problem = namespace_problem(namespace_id) or ("KV_STORE_MISSING" if store is None else None)
        self._seen: dict[str, tuple[int, str]] = {}  # newest generation this process has seen, per route

    def status(self) -> dict[str, object]:
        return {"connected": self._problem is None, "error": "not_configured" if self._problem else None,
                "reason": self._problem}

    def publish(self, snapshot: Snapshot) -> PublishResult:
        if self._problem:
            return PublishResult(NOT_CONFIGURED, self._problem, connected=False)
        try:
            raw = snapshot.encode()
            fresh = decode(raw)  # from here on only these bytes count, not the caller's mutable dict
            assert_clean(json.loads(raw)["data"])
        except SensitiveDataError as exc:
            return PublishResult(BLOCKED, "SENSITIVE:" + ",".join(sorted({f.rule for f in exc.findings})))
        except SnapshotError as exc:
            return PublishResult(REJECTED, exc.code)
        born = parse_utc(fresh.generated_at_utc)
        if born > self._now() + MAX_CLOCK_SKEW:
            return PublishResult(REJECTED, "GENERATED_IN_FUTURE")  # it would block every later write
        if born + timedelta(seconds=fresh.ttl_seconds) <= self._now():
            return PublishResult(REJECTED, "ALREADY_EXPIRED")
        return self._write(fresh, raw)

    def _compare(self, new: Snapshot, stored: bytes | None) -> str | None:
        """None = write it, "SAME" = already there, anything else = refuse."""
        digest = new.digest()
        generation, known = self._seen.get(new.route, (0, ""))
        current = None
        if stored is not None:
            try:
                current = decode(stored)
            except SnapshotError:
                current = None  # corrupt entry: the worker serves it as a miss, so a valid snapshot may replace it
        if current is not None and current.route == new.route and current.generation_id >= generation:
            generation, known = current.generation_id, current.digest()
            if new.generation_id > generation and new.generated_at_utc < current.generated_at_utc:
                return "STALE_TIMESTAMP"
        self._seen[new.route] = (generation, known)
        if new.generation_id < generation:
            return "STALE_GENERATION"
        if new.generation_id == generation and digest != known:
            return "GENERATION_CONFLICT"
        return "SAME" if current is not None and current.digest() == digest else None

    def _write(self, new: Snapshot, raw: bytes) -> PublishResult:
        assert self._store is not None
        put_tried, reason = False, ""
        for attempt in range(1, self._max_attempts + 1):
            if attempt > 1:
                self._sleep(0.5 * 2 ** (attempt - 2))
            step = "READ_FAILED"
            try:
                verdict = self._compare(new, self._store.get(new.key))
                if verdict == "SAME":
                    return PublishResult(WRITTEN if put_tried else UNCHANGED, attempts=attempt)
                if verdict:
                    return PublishResult(REJECTED, verdict, attempts=attempt)
                step, put_tried = "WRITE_FAILED", True
                self._store.put(new.key, raw, new.ttl_seconds)
                step = "VERIFY_FAILED"
                if self._compare(new, self._store.get(new.key)) == "SAME":
                    self._seen[new.route] = (new.generation_id, new.digest())
                    return PublishResult(WRITTEN, attempts=attempt)
            except Exception:  # the text of a client error can hold a URL or token: keep only the step
                pass
            reason = step
        return self._dead_letter(new, reason)

    def _dead_letter(self, new: Snapshot, reason: str) -> PublishResult:
        letter = DeadLetter(new.route, new.generation_id, new.digest(), reason, self._max_attempts,
                            self._now().strftime("%Y-%m-%dT%H:%M:%SZ"))
        try:
            self._dead_letters(letter)
            kept = True
        except Exception:
            kept = False  # reported to the caller, who still has the FAILED result
        return PublishResult(FAILED, reason, attempts=self._max_attempts, dead_lettered=kept)
