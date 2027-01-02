"""Rs 0 scoped HKDF secret broker (multi-tenant).

- Root keys come only from the environment: ROOT_MASTER_KEY_V1 or ROOT_MASTER_KEY (key_version 1) and optional
  ROOT_MASTER_KEY_V<n> (n >= 2) for rotation. Each is base64 of exactly 32 random bytes.
- Fail closed when a root key is missing, malformed, weak (too few distinct bytes or a
  repeating pattern) or equal to BACKUP_MASTER_KEY.
- Scope = (tenant_id, channel, account_id); subkey = HKDF-SHA256(root_v, salt,
  info = tenant|channel|account|v<n>). AES-256-GCM with AAD binding the same tuple, so a
  ciphertext never opens under another tenant, channel, account or key_version.
"""
from __future__ import annotations

import base64
import os
import re
import secrets
from dataclasses import dataclass
from typing import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..errors import SecretBrokerError

SALT = b"core-ops-engine/secrets-broker/v2"
ENVELOPE_TAG = "sb2"
ROOT_ENV = "ROOT_MASTER_KEY"
BACKUP_ENV = "BACKUP_MASTER_KEY"
_VERSIONED = re.compile(r"^ROOT_MASTER_KEY_V(\d+)$")
_SCOPE_PART = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
MIN_DISTINCT_BYTES = 16


class SecretsBrokerError(SecretBrokerError):
    """The scoped broker refused (bad key, wrong scope, tampered data, bad grant)."""


def key_is_weak(key: bytes) -> bool:
    if len(key) != 32 or len(set(key)) < MIN_DISTINCT_BYTES:
        return True
    return any(key == key[:n] * (32 // n) for n in (1, 2, 4, 8, 16))


def decode_key(name: str, raw: str | None) -> bytes:
    if not raw:
        raise SecretsBrokerError(f"{name} is not configured")
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        raise SecretsBrokerError(f"{name} is not valid base64") from None
    if key_is_weak(key):
        raise SecretsBrokerError(f"{name} must be 32 strong random bytes")
    return key


@dataclass(frozen=True)
class Scope:
    tenant_id: str
    channel: str
    account_id: str

    def __post_init__(self) -> None:
        for label in ("tenant_id", "channel", "account_id"):
            if not isinstance(getattr(self, label), str) or not _SCOPE_PART.match(getattr(self, label)):
                raise SecretsBrokerError(f"bad scope {label}")

    def info(self, version: int) -> bytes:
        return f"{self.tenant_id}|{self.channel}|{self.account_id}|v{version}".encode()


class RootKeys:
    def __init__(self, roots: Mapping[int, bytes], backup: bytes | None = None) -> None:
        if 1 not in roots:
            raise SecretsBrokerError(f"{ROOT_ENV} is not configured")
        for k in roots.values():
            if key_is_weak(k):
                raise SecretsBrokerError("root key is weak")
            if backup is not None and secrets.compare_digest(k, backup):
                raise SecretsBrokerError(f"{ROOT_ENV} must differ from {BACKUP_ENV}")
        if len({bytes(k) for k in roots.values()}) != len(roots):
            raise SecretsBrokerError("root key versions must all differ")
        self._roots = dict(roots)
        self.current_version = max(self._roots)

    def __repr__(self) -> str:
        return f"RootKeys(versions={self.versions}, keys=[REDACTED])"

    @property
    def versions(self) -> list[int]:
        return sorted(self._roots)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "RootKeys":
        env = os.environ if env is None else env
        # AUDIT-1: version 1 is ROOT_MASTER_KEY_V1 (the name wiring and the backup jobs use) or ROOT_MASTER_KEY
        old, v1 = env.get(ROOT_ENV), env.get(ROOT_ENV + "_V1")
        if old and v1 and not secrets.compare_digest(old.encode(), v1.encode()):
            raise SecretsBrokerError(f"{ROOT_ENV} and {ROOT_ENV}_V1 are both set and differ")
        roots = {1: decode_key(ROOT_ENV + "_V1" if v1 else ROOT_ENV, v1 or old)}
        for name, raw in env.items():
            m = _VERSIONED.match(name)
            if m and int(m.group(1)) >= 2:
                roots[int(m.group(1))] = decode_key(name, raw)
        backup = decode_key(BACKUP_ENV, env[BACKUP_ENV]) if env.get(BACKUP_ENV) else None
        return cls(roots, backup)

    def subkey(self, scope: Scope, version: int) -> bytes:
        if version not in self._roots:
            raise SecretsBrokerError(f"key_version {version} not loaded")
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=scope.info(version)).derive(
            self._roots[version])


def _aad(scope: Scope, version: int) -> bytes:
    return b"core-os-sb2|" + scope.info(version)


def parse_envelope(envelope: str) -> tuple[int, bytes, bytes]:
    try:
        tag, ver, nonce, ct = envelope.split(".")
        if tag != ENVELOPE_TAG or not ver.startswith("v"):
            raise ValueError
        return int(ver[1:]), base64.urlsafe_b64decode(nonce), base64.urlsafe_b64decode(ct)
    except (ValueError, AttributeError):
        raise SecretsBrokerError("malformed envelope") from None


class HKDFBroker:
    def __init__(self, keys: RootKeys) -> None:
        self.keys = keys

    def __repr__(self) -> str:
        return "HKDFBroker([REDACTED])"

    def encrypt(self, scope: Scope, plaintext: bytes, version: int | None = None) -> str:
        v = self.keys.current_version if version is None else version
        nonce = os.urandom(12)
        ct = AESGCM(self.keys.subkey(scope, v)).encrypt(nonce, plaintext, _aad(scope, v))
        b64 = base64.urlsafe_b64encode
        return f"{ENVELOPE_TAG}.v{v}.{b64(nonce).decode()}.{b64(ct).decode()}"

    def decrypt(self, scope: Scope, envelope: str) -> bytes:
        v, nonce, ct = parse_envelope(envelope)
        try:
            return AESGCM(self.keys.subkey(scope, v)).decrypt(nonce, ct, _aad(scope, v))
        except InvalidTag:
            raise SecretsBrokerError("authentication failed (wrong scope, version or tampered)") from None
