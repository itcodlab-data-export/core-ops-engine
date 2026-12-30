"""Small stand-in for core_os.backup_vault, used only while that package is on its own branch.

It has just the parts dr_storage calls. Once the real package is importable, support.toolkit() uses that instead.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum

from core_os.errors import CoreOSError, SecretBrokerError
from core_os.secret_broker import BackupCipher, _decode_key


class BackupError(CoreOSError):
    pass


class Stream(str, Enum):
    AMB, BDB, HBC = "AMB", "BDB", "HBC"


@dataclass(frozen=True)
class Item:
    name: str
    data: bytes


class StreamCipher:
    def __init__(self, key: bytes) -> None:
        self._cipher = BackupCipher(key)

    @classmethod
    def from_env(cls, env, *, allow_missing_root=False):
        key = _decode_key("BACKUP_MASTER_KEY", env.get("BACKUP_MASTER_KEY", ""))
        roots = [_decode_key(n, v) for n, v in env.items() if n.startswith("ROOT_MASTER_KEY")]
        if key in roots:
            raise BackupError("BACKUP_MASTER_KEY must differ from every ROOT_MASTER_KEY*")
        if not roots and not allow_missing_root:
            raise BackupError("no ROOT_MASTER_KEY* loaded")
        return cls(key)

    def seal(self, data: bytes, aad: bytes) -> bytes:
        return self._cipher.seal(data, aad.hex())

    def open(self, sealed: bytes, aad: bytes) -> bytes:
        try:
            return self._cipher.open(sealed, aad.hex())
        except SecretBrokerError:
            raise BackupError("authentication failed") from None


@dataclass
class Report:
    stream: str
    ok: bool = True
    error: str | None = None


class BackupRunner:
    def __init__(self, cipher, sink, sources, now) -> None:
        self._cipher, self._sink, self._sources, self._now = cipher, sink, sources, now

    def run_all(self):
        return {s: self._run(s) for s in Stream}

    def _run(self, stream):
        if stream not in self._sources:
            return Report(stream.value, False, "no source configured for this stream")
        plain = json.dumps([i.data.decode() for i in self._sources[stream]()]).encode()
        now = self._now()
        backup_id = f"{now:%Y%m%dT%H%M%SZ}-{hashlib.sha256(plain).hexdigest()[:8]}"
        sealed = self._cipher.seal(plain, backup_id.encode())
        self._sink.put(f"{stream.value}/{backup_id}.bundle", sealed)
        self._sink.put(f"{stream.value}/{backup_id}.manifest.json", json.dumps(
            {"created_at": now.isoformat(), "sha256": hashlib.sha256(sealed).hexdigest()}).encode())
        return Report(stream.value)


@dataclass
class Drill:
    backup_id: str | None = None
    created_at: str | None = None
    passed: bool = False
    items: int = 0
    rows: int = 0
    error: str | None = None


def run_drill(cipher, sink, stream):
    drill = Drill()
    try:
        done = [n for n in sink.names(f"{stream.value}/") if n.endswith(".manifest.json")]
        if not done:
            raise BackupError("no finished backup found")
        drill.backup_id = max(done).split("/")[1].removesuffix(".manifest.json")
        info = json.loads(sink.get(max(done)))
        sealed = sink.get(f"{stream.value}/{drill.backup_id}.bundle")
        if hashlib.sha256(sealed).hexdigest() != info["sha256"]:
            raise BackupError("bundle checksum mismatch")
        drill.items = len(json.loads(cipher.open(sealed, drill.backup_id.encode())))
        drill.created_at, drill.passed = info["created_at"], True
    except CoreOSError as exc:
        drill.error = str(exc)
    return drill
