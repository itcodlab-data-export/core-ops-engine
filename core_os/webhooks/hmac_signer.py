"""HMAC-SHA256 webhook signer and constant-time verifier with replay protection.

Signed string: "v1:" + timestamp + ":" + nonce + ":" + body. The signature is checked
before the nonce is stored, so a forged request can never burn a real nonce.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass
from typing import Mapping, Protocol

from ..errors import InboundRejected

MAX_SKEW_S = 300
SCHEME = "v1"
H_TS, H_NONCE, H_SIG = "x-core-timestamp", "x-core-nonce", "x-core-signature"
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
SIG_RE = re.compile(r"^v1=[0-9a-f]{64}$")
MIN_SECRET_BYTES = 32


class InvalidSignatureError(InboundRejected):
    """Missing, malformed or wrong signature, or tampered body."""


class ReplayAttackError(InboundRejected):
    """Timestamp outside the allowed skew, or nonce already seen."""


class NonceStore(Protocol):
    def add_if_absent(self, nonce: str, expires_at_s: int, now_s: int) -> bool:
        """Store the nonce; False if it already exists and has not expired at now_s."""


class InMemoryNonceStore:
    """Reference store. Production uses a shared store (EAC Durable Object or Neon)."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def add_if_absent(self, nonce: str, expires_at_s: int, now_s: int) -> bool:
        with self._lock:
            self._seen = {n: e for n, e in self._seen.items() if e > now_s}
            if nonce in self._seen:
                return False
            self._seen[nonce] = expires_at_s
            return True


def _check_secret(secret: bytes) -> bytes:
    if not isinstance(secret, bytes) or len(secret) < MIN_SECRET_BYTES:
        raise InvalidSignatureError("webhook secret missing or too short")
    return secret


def signature(secret: bytes, timestamp: int, nonce: str, body: bytes) -> str:
    msg = f"{SCHEME}:{timestamp}:{nonce}:".encode() + body
    return f"{SCHEME}=" + hmac.new(_check_secret(secret), msg, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class SignedHeaders:
    timestamp: int
    nonce: str
    signature: str

    def as_dict(self) -> dict[str, str]:
        return {H_TS: str(self.timestamp), H_NONCE: self.nonce, H_SIG: self.signature}


def sign(secret: bytes, body: bytes, *, timestamp: int, nonce: str) -> SignedHeaders:
    if not NONCE_RE.match(nonce):
        raise InvalidSignatureError("nonce must be 16-128 url-safe chars")
    return SignedHeaders(timestamp, nonce, signature(secret, timestamp, nonce, body))


def _header(headers: Mapping[str, str], name: str) -> str:
    for k, v in headers.items():
        if k.lower() == name:
            return v
    raise InvalidSignatureError(f"missing header {name}")


def verify(secret: bytes, body: bytes, headers: Mapping[str, str], *, now_s: int,
           nonces: NonceStore, max_skew_s: int = MAX_SKEW_S) -> SignedHeaders:
    """Return the verified headers or raise. Order: shape -> skew -> signature -> nonce."""
    raw_ts, nonce, sig = _header(headers, H_TS), _header(headers, H_NONCE), _header(headers, H_SIG)
    if not raw_ts.isdigit() or len(raw_ts) > 12 or not NONCE_RE.match(nonce) or not SIG_RE.match(sig):
        raise InvalidSignatureError("malformed signature headers")
    ts = int(raw_ts)
    if abs(now_s - ts) > max_skew_s:
        raise ReplayAttackError("timestamp outside allowed skew")
    if not hmac.compare_digest(signature(secret, ts, nonce, body), sig):
        raise InvalidSignatureError("signature mismatch")
    if not nonces.add_if_absent(nonce, ts + 2 * max_skew_s, now_s):
        raise ReplayAttackError("nonce already used")
    return SignedHeaders(ts, nonce, sig)
