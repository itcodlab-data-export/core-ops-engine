"""Outbound webhook envelopes, bounded retry and a zero-PII dead-letter queue.

Retry only on 502 / 503 / 504 / timeout, with bounded exponential backoff (no jitter, so
tests are deterministic). 400 / 401 / 403 and every other non-2xx go straight to the DLQ.
DLQ records hold ids, counts and codes only: never the body, URL, headers or error text.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from ..wiring.network_bindings import HttpTransport
from .hmac_signer import sign

RETRYABLE = frozenset({502, 503, 504})
NO_RETRY = frozenset({400, 401, 403})
TOPIC_RE = re.compile(r"^[a-z][a-z0-9_.]{2,63}$")
EMAIL_RE = re.compile(r"[^\s@\"']+@[^\s@\"']+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"\"\+\d[\d \-]{7,16}\d\"")  # quoted E.164-style string


class PayloadRejected(ValueError):
    """Payload is not JSON-safe or carries raw contact data (zero PII rule)."""


@dataclass(frozen=True)
class WebhookEnvelope:
    topic: str
    idempotency_key: str
    body: bytes
    headers: Mapping[str, str]


def canonical(payload: Mapping[str, Any]) -> bytes:
    try:
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError):
        raise PayloadRejected("payload must be plain JSON") from None
    if EMAIL_RE.search(text) or PHONE_RE.search(text):
        raise PayloadRejected("payload contains a raw email or phone; send HMACs only")
    return text.encode("ascii")


def idempotency_key(topic: str, body: bytes) -> str:
    return "idk_" + hashlib.sha256(topic.encode() + b"\n" + body).hexdigest()[:40]


def build_envelope(topic: str, payload: Mapping[str, Any], *, secret: bytes, now_s: int,
                   nonce: str) -> WebhookEnvelope:
    if not TOPIC_RE.match(topic):
        raise PayloadRejected("bad topic")
    body = canonical(payload)
    key = idempotency_key(topic, body)
    headers = {"content-type": "application/json", "x-core-topic": topic, "idempotency-key": key,
               **sign(secret, body, timestamp=now_s, nonce=nonce).as_dict()}
    return WebhookEnvelope(topic, key, body, headers)


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_delay_s: float = 2.0
    max_delay_s: float = 300.0
    timeout_s: float = 10.0

    def delay(self, attempt: int) -> float:
        return min(self.max_delay_s, self.base_delay_s * (2 ** (attempt - 1)))


@dataclass(frozen=True)
class DeadLetter:
    idempotency_key: str
    topic: str
    attempts: int
    last_status: str  # "403", "504", "TIMEOUT", "NETWORK"
    reason: str       # NON_RETRYABLE | NETWORK_ERROR | UNEXPECTED_STATUS | RETRY_EXHAUSTED


class DeadLetterStore(Protocol):
    def put(self, record: DeadLetter) -> None: ...


class InMemoryDLQ:
    def __init__(self) -> None:
        self.records: list[DeadLetter] = []

    def put(self, record: DeadLetter) -> None:
        self.records.append(record)


@dataclass(frozen=True)
class DeliveryResult:
    status: str  # DELIVERED | DEAD_LETTERED | DUPLICATE
    attempts: int
    last_status: str


class WebhookDispatcher:
    def __init__(self, transport: HttpTransport, dlq: DeadLetterStore, *,
                 policy: RetryPolicy | None = None, sleep: Callable[[float], None]) -> None:
        self._transport, self._dlq, self._sleep = transport, dlq, sleep
        self._policy = policy or RetryPolicy()
        self._delivered: set[str] = set()

    def deliver(self, env: WebhookEnvelope, url: str) -> DeliveryResult:
        if env.idempotency_key in self._delivered:
            return DeliveryResult("DUPLICATE", 0, "SKIPPED")
        p, last = self._policy, "NONE"
        for attempt in range(1, p.max_attempts + 1):
            try:
                code = self._transport.perform("POST", url, env.headers, env.body, p.timeout_s).status
                last = str(code)
            except TimeoutError:
                code, last = None, "TIMEOUT"
            except OSError:
                code, last = -1, "NETWORK"
            if code is not None and 200 <= code < 300:
                self._delivered.add(env.idempotency_key)
                return DeliveryResult("DELIVERED", attempt, last)
            if code is not None and code not in RETRYABLE:
                reason = ("NON_RETRYABLE" if code in NO_RETRY else
                          "NETWORK_ERROR" if code == -1 else "UNEXPECTED_STATUS")
                return self._dead(env, attempt, last, reason)
            if attempt < p.max_attempts:
                self._sleep(p.delay(attempt))
        return self._dead(env, p.max_attempts, last, "RETRY_EXHAUSTED")

    def _dead(self, env: WebhookEnvelope, attempts: int, last: str, reason: str) -> DeliveryResult:
        self._dlq.put(DeadLetter(env.idempotency_key, env.topic, attempts, last, reason))
        return DeliveryResult("DEAD_LETTERED", attempts, last)
