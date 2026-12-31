"""Sliding-window rate limits for the control API, as plain ASGI middleware (no web framework import).

Add it last, so it runs first: app.add_middleware(RateLimitMiddleware). A refused call gets
429 + Retry-After before auth, body parsing or any database work.
- Auth failures: off by default. The scoped Postgres lockout (auth_lockout.py) replaces the old per-address
  lockout, which behind one proxy locked every operator out. Pass `auth_failures` only for a standalone test.
- Writes: each write endpoint has its own budget per client and token, so a flood on one
  endpoint cannot use up the kill switch's budget.
State is in memory, per process. Any doubt inside the limiter is a refusal.
"""
from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

PREFIX = "/api/v1/control/"
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class Limit:
    max_hits: int
    window_s: float

    def __post_init__(self) -> None:
        if self.max_hits < 1 or not self.window_s > 0:
            raise ValueError("limit must be positive")


@dataclass(frozen=True)
class RatePolicy:
    auth_failures: Limit | None = None
    default_write: Limit = Limit(30, 60)
    writes: Mapping[str, Limit] = field(default_factory=lambda: {
        "kill-switch": Limit(20, 60), "pause": Limit(30, 60), "resolve": Limit(60, 60),
        "approvals": Limit(60, 60), "onboarding": Limit(10, 60)})


class SlidingWindowLimiter:
    """check() looks, hit() counts. Both return 0 when allowed, else the seconds to wait."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, max_keys: int = 10_000) -> None:
        self._clock, self._max_keys = clock, max_keys
        self._hits: dict[str, tuple[deque[float], float]] = {}
        self._lock = threading.Lock()

    def _wait(self, key: str, limit: Limit, now: float) -> int:
        hits = self._hits.get(key, (deque(), 0.0))[0]
        while hits and hits[0] <= now - limit.window_s:
            hits.popleft()
        if len(hits) < limit.max_hits:
            return 0
        return max(1, math.ceil(hits[len(hits) - limit.max_hits] + limit.window_s - now))

    def check(self, key: str, limit: Limit) -> int:
        with self._lock:
            return self._wait(key, limit, self._clock())

    def hit(self, key: str, limit: Limit) -> int:
        """A refused call is not counted, so a flood cannot extend its own lockout."""
        with self._lock:
            now = self._clock()
            wait = self._wait(key, limit, now)
            if wait:
                return wait
            if key not in self._hits and len(self._hits) >= self._max_keys:
                self._hits = {k: v for k, v in self._hits.items() if v[0] and v[0][-1] > now - v[1]}
                if len(self._hits) >= self._max_keys:
                    return max(1, math.ceil(limit.window_s))  # table full: refuse, never forget a counter
            self._hits.setdefault(key, (deque(), limit.window_s))[0].append(now)
            return 0


def write_group(path: str) -> str:
    parts = path.removeprefix(PREFIX).strip("/").split("/")
    return {"channels": "pause", "reconciliation": "resolve"}.get(parts[0], parts[0])


def client_address(scope: Mapping[str, Any]) -> str:
    """The TCP peer. Forwarded headers are not trusted; pass another client_key behind a known proxy."""
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


class RateLimitMiddleware:
    def __init__(self, app: Callable, *, policy: RatePolicy | None = None, limiter: SlidingWindowLimiter | None = None,
                 client_key: Callable[[Mapping[str, Any]], str] = client_address) -> None:
        self.app, self.policy = app, policy or RatePolicy()
        self.limiter, self.client_key = limiter or SlidingWindowLimiter(), client_key

    def _refuse_for(self, scope: Mapping[str, Any]) -> int:
        client = self.client_key(scope)
        wait = self.limiter.check(f"auth:{client}", self.policy.auth_failures) if self.policy.auth_failures else 0
        if wait or scope["method"] not in WRITE_METHODS:
            return wait
        token = dict(scope["headers"]).get(b"authorization", b"")
        who = hashlib.sha256(token).hexdigest()[:16]  # the token itself is never kept
        group = write_group(scope["path"])
        known = group if group in self.policy.writes else "other"
        return self.limiter.hit(f"write:{known}:{client}:{who}",
                                self.policy.writes.get(group, self.policy.default_write))

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            await self.app(scope, receive, send)
            return
        try:
            wait = self._refuse_for(scope)
        except Exception:  # noqa: BLE001 - a limiter fault refuses the call
            wait = 60
        if wait:
            await _too_many(send, wait)
            return

        async def watch(message: dict) -> None:
            if message["type"] == "http.response.start" and message["status"] == 401 and self.policy.auth_failures:
                self.limiter.hit(f"auth:{self.client_key(scope)}", self.policy.auth_failures)
            await send(message)
        await self.app(scope, receive, watch)


async def _too_many(send: Callable, wait: int) -> None:
    body = json.dumps({"error": {"code": "RATE_LIMITED", "fields": []}}).encode()
    await send({"type": "http.response.start", "status": 429, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
        (b"retry-after", str(wait).encode()), (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": body})
