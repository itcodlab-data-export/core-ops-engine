"""EAC answer attestation, version 2 (the format apps/eac-worker/src/attest.ts produces).

The Worker signs every 200 answer with HMAC-SHA256 under a key id (`kid`). The signed text is these lines,
joined by "\\n":
    eac-attest-v2, kid, path, nonce, tenant_id, issued_at_ms, expires_at_ms, decision,
    sha256(request body) hex, sha256(raw answer) hex
`decision` is the verdict of a /revalidate answer, or SYNC_OK / SYNC_FAIL for /sync. The client refuses an
answer that is unsigned, tampered, signed under an unknown kid, expired, issued too far from its own clock,
valid for too long, or whose decision line does not match the answer it carries. Every refusal = HOLD.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any, Mapping

VERSION = "eac-attest-v2"
MAX_SKEW_MS = 30_000        # issued_at may differ this much from the local clock
MAX_TTL_MS = 60_000         # an answer is valid for at most a minute
NONCE = re.compile(r"[0-9a-f]{32}")
KID = re.compile(r"[A-Za-z0-9_-]{1,32}")
TENANT = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class AttestError(Exception):
    """Why an answer is not trusted. The message never holds a key, token or signature."""


@dataclass(frozen=True)
class Attestation:
    kid: str
    issued_at: int
    expires_at: int
    signature: str


def decision_of(path: str, answer: Mapping[str, Any]) -> str:
    if path == "/sync":
        return "SYNC_OK" if answer.get("ok") is True else "SYNC_FAIL"
    verdict = answer.get("verdict")
    return verdict if isinstance(verdict, str) and verdict.isalpha() and verdict.isupper() else "NONE"


def canonical(kid: str, path: str, nonce: str, tenant: str, issued_at: int, expires_at: int, decision: str,
              sent: bytes, raw: bytes) -> bytes:
    return "\n".join([VERSION, kid, path, nonce, tenant, str(issued_at), str(expires_at), decision,
                      hashlib.sha256(sent).hexdigest(), hashlib.sha256(raw).hexdigest()]).encode()


def sign(key: str, *parts: Any) -> str:
    return hmac.new(key.encode(), canonical(*parts), hashlib.sha256).hexdigest()


def _int(value: str | None) -> int:
    if not isinstance(value, str) or not value.isdigit() or len(value) > 15:
        raise AttestError("attestation time is missing or malformed")
    return int(value)


def read_headers(headers: Mapping[str, str]) -> Attestation:
    kid, sig = headers.get("x-eac-kid") or "", headers.get("x-eac-signature") or ""
    if not KID.fullmatch(kid):
        raise AttestError("answer is not signed (no key id)")
    if not _HEX64.fullmatch(sig):
        raise AttestError("answer is not signed")
    return Attestation(kid, _int(headers.get("x-eac-issued-at")), _int(headers.get("x-eac-expires-at")), sig)


def verify(att: Attestation, keys: Mapping[str, str], *, path: str, nonce: str, tenant: str, sent: bytes,
           raw: bytes, answer: Mapping[str, Any], now_ms: int) -> None:
    """Raise AttestError unless the answer is fresh, signed under a known kid and matches this request."""
    key = keys.get(att.kid)
    if not key:
        raise AttestError("answer is signed under an unknown key id")
    if att.expires_at <= att.issued_at or att.expires_at - att.issued_at > MAX_TTL_MS:
        raise AttestError("attestation validity window is not allowed")
    if abs(now_ms - att.issued_at) > MAX_SKEW_MS:
        raise AttestError("attestation clock is skewed")
    if now_ms >= att.expires_at:
        raise AttestError("attestation expired")
    want = sign(key, att.kid, path, nonce, tenant, att.issued_at, att.expires_at, decision_of(path, answer), sent, raw)
    if not hmac.compare_digest(want, att.signature):
        raise AttestError("answer is not signed by the EAC")
