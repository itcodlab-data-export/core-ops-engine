"""Right-to-erasure processor with an immutable, non-PII tombstone ledger.

Identifiers are normalized, then hashed with HMAC-SHA256 under the env ERASURE_HMAC_KEY
(fail closed if missing). Only the hash survives; every tombstone is checked to hold no
raw or normalized email / phone before it is stored. Re-erasing the same subject returns
the original receipt (idempotent).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import threading
from dataclasses import asdict, dataclass
from types import MappingProxyType
from typing import Mapping

from ..errors import CoreOSError

KINDS = {"email", "phone"}
REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MIN_KEY_BYTES = 32


class ErasureError(CoreOSError):
    """Erasure refused: key missing, bad identifier, or raw PII would survive."""


@dataclass(frozen=True)
class ErasureReceipt:
    receipt_id: str
    subject_hash: str
    kind: str
    request_ref: str
    processed_at_s: int
    status: str = "ERASED"


def normalize(identifier: str, kind: str) -> str:
    if kind not in KINDS or not isinstance(identifier, str):
        raise ErasureError("kind must be email or phone")
    value = identifier.strip()
    if kind == "email":
        value = value.lower()
        if value.count("@") != 1 or "." not in value.rsplit("@", 1)[1] or " " in value:
            raise ErasureError("not an email address")
        return value
    digits = re.sub(r"[^\d]", "", value)
    if not 8 <= len(digits) <= 15:
        raise ErasureError("not a phone number")
    return "+" + digits


def load_key(env: Mapping[str, str] | None = None) -> bytes:
    env = os.environ if env is None else env
    raw = (env.get("ERASURE_HMAC_KEY") or "").strip()
    if not raw:
        raise ErasureError("ERASURE_HMAC_KEY not configured")
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        raise ErasureError("ERASURE_HMAC_KEY is not valid base64") from None
    if len(key) < MIN_KEY_BYTES:
        raise ErasureError("ERASURE_HMAC_KEY must decode to 32+ bytes")
    return key


class ErasureLedger:
    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
            raise ErasureError("ERASURE_HMAC_KEY missing or too short")
        self._key = key
        self._entries: dict[str, ErasureReceipt] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"ErasureLedger(entries={len(self._entries)}, key=[REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "ErasureLedger":
        return cls(load_key(env))

    def subject_hash(self, identifier: str, kind: str) -> str:
        norm = normalize(identifier, kind)
        return "eh1_" + hmac.new(self._key, f"{kind}:{norm}".encode(), hashlib.sha256).hexdigest()

    def erase(self, identifier: str, kind: str, *, request_ref: str, now_s: int) -> ErasureReceipt:
        if not REF_RE.match(request_ref or ""):
            raise ErasureError("request_ref must be 1-64 url-safe chars (no PII)")
        h = self.subject_hash(identifier, kind)
        with self._lock:
            if h in self._entries:
                return self._entries[h]
            rid = "er_" + hashlib.sha256(f"{h}|{request_ref}".encode()).hexdigest()[:24]
            receipt = ErasureReceipt(rid, h, kind, request_ref, int(now_s))
            assert_no_raw(asdict(receipt), identifier, kind)
            self._entries[h] = receipt
            return receipt

    def is_erased(self, identifier: str, kind: str) -> bool:
        return self.subject_hash(identifier, kind) in self._entries

    def tombstones(self) -> tuple[Mapping[str, object], ...]:
        with self._lock:
            return tuple(MappingProxyType(asdict(r)) for r in self._entries.values())


def assert_no_raw(record: Mapping[str, object], identifier: str, kind: str) -> None:
    """Raise if the raw, normalized or digits-only identifier appears in any value."""
    norm = normalize(identifier, kind)
    needles = {identifier.strip().lower(), norm.lower(), norm.lstrip("+")}
    blob = " ".join(str(v).lower() for v in record.values())
    if any(n and n in blob for n in needles):
        raise ErasureError("raw identifier would survive in the tombstone")
