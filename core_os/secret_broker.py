"""Zero-cost HKDF scoped secret broker (no KMS).

- ROOT_MASTER_KEY_V<n> come only from the environment / CI secrets, never from Neon.
- Scoped subkey = HKDF-SHA256(root_v, salt, info = branch|account|v<n>).
- AES-256-GCM, AAD binds branch, account, key_version: a ciphertext cannot be moved
  to another scope or version without failing authentication.
- Workers get plaintext only through a one-time lease token with a short TTL.
- BACKUP_MASTER_KEY is a separate path and must differ from every root key.
- RedactingFilter scrubs every loaded secret and known token shapes from logs.
"""
from __future__ import annotations

import base64
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import SecretBrokerError

SALT = b"core-ops-engine/secret-broker/v1"
ROOT_ENV = re.compile(r"^ROOT_MASTER_KEY_V(\d+)$")
LEASE_TTL_S = 60
MAX_LEASE_TTL_S = 300

_REGISTRY: set[str] = set()
_REGISTRY_LOCK = threading.Lock()


def _register(value: str) -> None:
    if value:
        with _REGISTRY_LOCK:
            _REGISTRY.add(value)


def register_secret(value: str) -> None:
    """Add a runtime secret (token, DSN) to the log-redaction registry."""
    _register(value)


def _decode_key(name: str, raw: str) -> bytes:
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        raise SecretBrokerError(f"{name} is not valid base64") from None
    if len(key) != 32:
        raise SecretBrokerError(f"{name} must decode to 32 bytes")
    _register(raw)
    return key


def _scope(part: str, label: str) -> str:
    if not part or "|" in part:
        raise SecretBrokerError(f"bad {label}")
    return part


class KeyRing:
    def __init__(self, roots: Mapping[int, bytes]) -> None:
        if not roots:
            raise SecretBrokerError("no ROOT_MASTER_KEY_V<n> configured")
        self._roots = dict(roots)
        self.current_version = max(self._roots)

    def __repr__(self) -> str:
        return f"KeyRing(versions={sorted(self._roots)}, keys=[REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "KeyRing":
        env = os.environ if env is None else env
        roots = {}
        for name, raw in env.items():
            m = ROOT_ENV.match(name)
            if m:
                roots[int(m.group(1))] = _decode_key(name, raw)
        return cls(roots)

    def derive(self, branch: str, account_id: str, version: int) -> bytes:
        if version not in self._roots:
            raise SecretBrokerError(f"key_version {version} not loaded")
        info = f"{_scope(branch, 'branch')}|{_scope(account_id, 'account_id')}|v{version}".encode()
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(self._roots[version])

    def has_key(self, key: bytes) -> bool:
        return any(secrets.compare_digest(key, r) for r in self._roots.values())


def _aad(branch: str, account_id: str, version: int) -> bytes:
    return f"core-os|{branch}|{account_id}|v{version}".encode()


def encrypt(ring: KeyRing, branch: str, account_id: str, plaintext: bytes, version: int | None = None) -> str:
    v = ring.current_version if version is None else version
    nonce = os.urandom(12)
    ct = AESGCM(ring.derive(branch, account_id, v)).encrypt(nonce, plaintext, _aad(branch, account_id, v))
    return f"v{v}.{base64.urlsafe_b64encode(nonce).decode()}.{base64.urlsafe_b64encode(ct).decode()}"


def _parse(envelope: str) -> tuple[int, bytes, bytes]:
    try:
        ver, nonce, ct = envelope.split(".")
        if not ver.startswith("v"):
            raise ValueError
        return int(ver[1:]), base64.urlsafe_b64decode(nonce), base64.urlsafe_b64decode(ct)
    except ValueError:
        raise SecretBrokerError("malformed envelope") from None


def decrypt(ring: KeyRing, branch: str, account_id: str, envelope: str) -> bytes:
    v, nonce, ct = _parse(envelope)
    try:
        return AESGCM(ring.derive(branch, account_id, v)).decrypt(nonce, ct, _aad(branch, account_id, v))
    except InvalidTag:
        raise SecretBrokerError("authentication failed (wrong scope, version or tampered)") from None


def rotate(ring: KeyRing, branch: str, account_id: str, envelope: str) -> str:
    """Re-encrypt under the current key_version (old version must still be loaded)."""
    return encrypt(ring, branch, account_id, decrypt(ring, branch, account_id, envelope))


def envelope_version(envelope: str) -> int:
    return _parse(envelope)[0]


@dataclass
class _Lease:
    branch: str
    account_id: str
    envelope: str
    expires_at: float


class SecretBroker:
    """Hands plaintext to workers through one-time, short-TTL lease tokens."""

    def __init__(self, ring: KeyRing, clock: Callable[[], float] = time.monotonic) -> None:
        self._ring = ring
        self._clock = clock
        self._leases: dict[str, _Lease] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "SecretBroker([REDACTED])"

    def seal(self, branch: str, account_id: str, plaintext: str) -> str:
        _register(plaintext)
        return encrypt(self._ring, branch, account_id, plaintext.encode())

    def issue_lease(self, branch: str, account_id: str, envelope: str, ttl_s: int = LEASE_TTL_S) -> str:
        if not 0 < ttl_s <= MAX_LEASE_TTL_S:
            raise SecretBrokerError("lease ttl must be 1..300 s")
        decrypt(self._ring, branch, account_id, envelope)  # fail early on wrong scope
        token = "lease_" + secrets.token_urlsafe(32)
        _register(token)
        with self._lock:
            self._leases[token] = _Lease(branch, account_id, envelope, self._clock() + ttl_s)
        return token

    def redeem(self, token: str) -> str:
        with self._lock:
            lease = self._leases.pop(token, None)  # one-time: removed on first use
        if lease is None:
            raise SecretBrokerError("unknown or already used lease")
        if self._clock() >= lease.expires_at:
            raise SecretBrokerError("lease expired")
        value = decrypt(self._ring, lease.branch, lease.account_id, lease.envelope).decode()
        _register(value)
        return value


class BackupCipher:
    """Independent backup path: BACKUP_MASTER_KEY only, never a root key."""

    def __init__(self, backup_key: bytes, ring: KeyRing | None = None) -> None:
        if len(backup_key) != 32:
            raise SecretBrokerError("BACKUP_MASTER_KEY must be 32 bytes")
        if ring is not None and ring.has_key(backup_key):
            raise SecretBrokerError("BACKUP_MASTER_KEY must differ from every ROOT_MASTER_KEY")
        self._key = backup_key

    def __repr__(self) -> str:
        return "BackupCipher([REDACTED])"

    @classmethod
    def from_env(cls, ring: KeyRing | None = None, env: Mapping[str, str] | None = None) -> "BackupCipher":
        env = os.environ if env is None else env
        raw = env.get("BACKUP_MASTER_KEY")
        if not raw:
            raise SecretBrokerError("BACKUP_MASTER_KEY not configured")
        return cls(_decode_key("BACKUP_MASTER_KEY", raw), ring)

    def seal(self, data: bytes, label: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + AESGCM(self._key).encrypt(nonce, data, f"core-os-backup|{label}".encode())

    def open(self, blob: bytes, label: str) -> bytes:
        try:
            return AESGCM(self._key).decrypt(blob[:12], blob[12:], f"core-os-backup|{label}".encode())
        except InvalidTag:
            raise SecretBrokerError("backup authentication failed") from None


TOKEN_SHAPES = [
    re.compile(r"lease_[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"(?i)(postgres(?:ql)?://[^:\s/]+:)[^@\s]+@"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
]


def redact(text: str) -> str:
    with _REGISTRY_LOCK:
        known = sorted(_REGISTRY, key=len, reverse=True)
    for value in known:
        if value and value in text:
            text = text.replace(value, "[REDACTED]")
    for pat in TOKEN_SHAPES:
        text = pat.sub(lambda m: (m.group(1) + "[REDACTED]@") if pat.groups else "[REDACTED]", text)
    return text


class RedactingFilter(logging.Filter):
    """Attach to every handler: no plaintext secret reaches a log line."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        # Tracebacks and stack dumps are rendered here, redacted, and the raw objects dropped, so no
        # formatter can print a secret from an exception message or a frame.
        if record.exc_info:
            record.exc_text = redact(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True
