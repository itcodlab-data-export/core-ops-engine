"""AES-256-GCM for backups, keyed only by BACKUP_MASTER_KEY.

The backup key must differ from every ROOT_MASTER_KEY* in the environment. By default at least one
root key must be loaded, because "different" cannot be proven against nothing. A disaster restore on
a machine that no longer has the root key passes allow_missing_root=True; a matching key still fails.

Sealed layout: MAGIC | salt (16) | nonce (12) | ciphertext + tag. Each bundle gets its own HKDF subkey.
"""
from __future__ import annotations

import os
import secrets
from typing import Iterable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..errors import CoreOSError, SecretBrokerError
from ..secret_broker import _decode_key

BACKUP_ENV = "BACKUP_MASTER_KEY"
ROOT_PREFIX = "ROOT_MASTER_KEY"
MAGIC = b"COSBAK1\n"
SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
INFO = b"core-ops-engine/backups/v1"


class BackupError(CoreOSError):
    """A backup or restore step refused to continue. Messages never hold key material or data."""


def _load(name: str, raw: str) -> bytes:
    try:
        return _decode_key(name, raw)  # also registers the value with the log redactor
    except SecretBrokerError as exc:
        raise BackupError(str(exc)) from None


class StreamCipher:
    def __init__(self, backup_key: bytes, root_keys: Iterable[bytes], *, allow_missing_root: bool = False) -> None:
        roots = list(root_keys)
        if len(backup_key) != 32:
            raise BackupError(f"{BACKUP_ENV} must be 32 bytes")
        if not roots and not allow_missing_root:
            raise BackupError(f"no {ROOT_PREFIX}* loaded: cannot prove the backup key is separate")
        if any(secrets.compare_digest(backup_key, root) for root in roots):
            raise BackupError(f"{BACKUP_ENV} must differ from every {ROOT_PREFIX}*")
        self._key = backup_key

    def __repr__(self) -> str:
        return "StreamCipher([REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, *, allow_missing_root: bool = False) -> "StreamCipher":
        env = os.environ if env is None else env
        raw = env.get(BACKUP_ENV)
        if not raw:
            raise BackupError(f"{BACKUP_ENV} not configured")
        # Every variable with the prefix counts, so an empty or malformed root key also stops here.
        roots = [_load(name, value) for name, value in env.items() if name.startswith(ROOT_PREFIX)]
        return cls(_load(BACKUP_ENV, raw), roots, allow_missing_root=allow_missing_root)

    def _aead(self, salt: bytes) -> AESGCM:
        return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO).derive(self._key))

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
        return MAGIC + salt + nonce + self._aead(salt).encrypt(nonce, plaintext, MAGIC + aad)

    def open(self, sealed: bytes, aad: bytes) -> bytes:
        if len(sealed) < HEADER_LEN + TAG_LEN or not sealed.startswith(MAGIC):
            raise BackupError("not a backup bundle, or truncated")
        salt = sealed[len(MAGIC):len(MAGIC) + SALT_LEN]
        nonce = sealed[len(MAGIC) + SALT_LEN:HEADER_LEN]
        try:
            return self._aead(salt).decrypt(nonce, sealed[HEADER_LEN:], MAGIC + aad)
        except InvalidTag:
            raise BackupError("authentication failed (wrong key, changed manifest or tampered bundle)") from None
