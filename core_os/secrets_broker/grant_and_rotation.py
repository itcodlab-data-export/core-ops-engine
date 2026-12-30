"""One-time secret grants, key_version rotation and redacted logging for the scoped broker.

Grants: a worker gets plaintext only by redeeming a short-TTL token once. Only the token's
SHA-256 is stored, so a dump of the grant table holds nothing usable. Redeem burns the grant
before anything else, so a second redeem fails even if the first one crashed.

Rotation: load ROOT_MASTER_KEY_V<n> next to the old key, re-encrypt in batches (old envelopes
keep decrypting meanwhile); `still_using(old)` must be empty before the old key is unloaded.

Redaction: grant tokens and redeemed plaintexts are registered; `redact()` and RedactedLogger
scrub them, and `safe_errors()` re-raises as a redacted SecretsBrokerError with no chain.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

from .hkdf_broker import HKDFBroker, Scope, SecretsBrokerError, parse_envelope

GRANT_TTL_S, MAX_GRANT_TTL_S = 60, 300
_MIN_SECRET = 6
_registry: set[str] = set()
_reg_lock = threading.Lock()


def register_secret(value: str) -> None:
    if isinstance(value, str) and len(value) >= _MIN_SECRET:
        with _reg_lock:
            _registry.add(value)


def redact(text: str) -> str:
    with _reg_lock:
        known = sorted(_registry, key=len, reverse=True)
    for value in known:
        text = text.replace(value, "[REDACTED]")
    return text


class RedactedLogger(logging.LoggerAdapter):
    """Logger wrapper: the formatted message is redacted before any handler sees it."""

    def __init__(self, logger: logging.Logger) -> None:
        super().__init__(logger, {})

    def log(self, level: int, msg: object, *args: object, **kwargs: object) -> None:
        text = str(msg) % args if args else str(msg)
        super().log(level, redact(text), **kwargs)


@contextmanager
def safe_errors(action: str) -> Iterator[None]:
    try:
        yield
    except Exception as exc:
        raise SecretsBrokerError(f"{action} failed: {redact(str(exc))}") from None


@dataclass
class _Grant:
    scope: Scope
    envelope: str
    expires_at: float


class GrantIssuer:
    def __init__(self, broker: HKDFBroker, clock: Callable[[], float] = time.monotonic) -> None:
        self._broker = broker
        self._clock = clock
        self._grants: dict[str, _Grant] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"GrantIssuer(open_grants={len(self._grants)}, [REDACTED])"

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def issue(self, scope: Scope, envelope: str, ttl_s: int = GRANT_TTL_S) -> str:
        if not 0 < ttl_s <= MAX_GRANT_TTL_S:
            raise SecretsBrokerError("grant ttl must be 1..300 s")
        self._broker.decrypt(scope, envelope)  # fail early on a wrong scope or a tampered envelope
        token = "grant_" + secrets.token_urlsafe(32)
        register_secret(token)
        with self._lock:
            self._grants[self._digest(token)] = _Grant(scope, envelope, self._clock() + ttl_s)
        return token

    def redeem(self, token: str) -> str:
        with self._lock:
            grant = self._grants.pop(self._digest(token), None) if isinstance(token, str) else None
        if grant is None:
            raise SecretsBrokerError("unknown or already used grant")
        if self._clock() >= grant.expires_at:
            raise SecretsBrokerError("grant expired")
        value = self._broker.decrypt(grant.scope, grant.envelope).decode()
        register_secret(value)
        return value

    def purge_expired(self) -> int:
        now = self._clock()
        with self._lock:
            dead = [k for k, g in self._grants.items() if now >= g.expires_at]
            for k in dead:
                del self._grants[k]
        return len(dead)


@dataclass(frozen=True)
class RotationReport:
    rotated: tuple[str, ...]
    already_current: tuple[str, ...]
    failed: tuple[str, ...]
    new_envelopes: dict


def rotate_envelope(broker: HKDFBroker, scope: Scope, envelope: str) -> str:
    return broker.encrypt(scope, broker.decrypt(scope, envelope))


def rotate_batch(broker: HKDFBroker, items: Iterable[tuple[str, Scope, str]], batch_size: int = 100) -> RotationReport:
    """Re-encrypt `(item_id, scope, envelope)` under the current key_version, batch by batch."""
    if not 1 <= batch_size <= 1000:
        raise SecretsBrokerError("batch_size must be 1..1000")
    current = broker.keys.current_version
    rotated, same, failed, out = [], [], [], {}
    items = list(items)
    for start in range(0, len(items), batch_size):
        for item_id, scope, env in items[start:start + batch_size]:
            try:
                if parse_envelope(env)[0] == current:
                    same.append(item_id)
                    continue
                out[item_id] = rotate_envelope(broker, scope, env)
                rotated.append(item_id)
            except SecretsBrokerError:
                failed.append(item_id)
    return RotationReport(tuple(rotated), tuple(same), tuple(failed), out)


def still_using(envelopes: Iterable[tuple[str, str]], version: int) -> list[str]:
    """Item ids whose envelope still needs `version`; must be empty before that key is unloaded."""
    return [item_id for item_id, env in envelopes if parse_envelope(env)[0] == version]
