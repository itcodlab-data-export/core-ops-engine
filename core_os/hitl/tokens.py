"""One-time review tokens: 10 minute TTL, constant-time verify, burned on first redeem.

Only an HMAC-SHA256 digest of each token is kept in memory, bound to its ticket id, so the plain
token exists only in the reviewer's hands. A new token for a ticket replaces the old one.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

from core_os.hitl.errors import InvalidReviewToken

TOKEN_TTL_S = 10 * 60
MIN_SECRET_BYTES = 32


@dataclass(frozen=True, slots=True)
class _Pending:
    digest: bytes
    expires_at: float


class ReviewTokenIssuer:
    def __init__(self, secret: bytes, *, clock: Callable[[], float] = time.time, ttl_s: int = TOKEN_TTL_S) -> None:
        if not isinstance(secret, bytes) or len(secret) < MIN_SECRET_BYTES:
            raise ValueError(f"token secret must be at least {MIN_SECRET_BYTES} random bytes")
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        self._secret = secret
        self._clock = clock
        self.ttl_s = ttl_s
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()

    def _digest(self, ticket_id: str, token: str) -> bytes:
        msg = f"hitl-review-v1\x00{ticket_id}\x00{token}".encode()
        return hmac.new(self._secret, msg, hashlib.sha256).digest()

    def issue(self, ticket_id: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._pending[ticket_id] = _Pending(self._digest(ticket_id, token), self._clock() + self.ttl_s)
        return token

    def redeem(self, ticket_id: str, token: str) -> None:
        """Verify and burn. Raises InvalidReviewToken for wrong, expired, reused or foreign tokens."""
        if not isinstance(token, str) or not token:
            raise InvalidReviewToken("missing review token")
        candidate = self._digest(ticket_id, token)
        with self._lock:
            pending = self._pending.get(ticket_id)
            # Compare against a dummy digest when nothing is pending so timing does not reveal state.
            expected = pending.digest if pending is not None else self._digest(ticket_id, "\x00none")
            match = hmac.compare_digest(candidate, expected)
            if pending is None or not match:
                raise InvalidReviewToken("review token rejected")
            del self._pending[ticket_id]  # single use: burned whether or not it was still fresh
            if self._clock() >= pending.expires_at:
                raise InvalidReviewToken("review token expired")

    def revoke(self, ticket_id: str) -> bool:
        with self._lock:
            return self._pending.pop(ticket_id, None) is not None

    def has_pending(self, ticket_id: str) -> bool:
        with self._lock:
            return ticket_id in self._pending
