"""Shared fakes and sample sources. Keys are random per test run; nothing here is real."""
from __future__ import annotations

import base64
import os
from datetime import datetime, timezone

from core_os.backup_vault.archive import Item
from core_os.backup_vault.crypto import StreamCipher
from core_os.backup_vault.manifest import Stream
from core_os.backup_vault.runner import BackupRunner

NOW = datetime(2026, 12, 31, 1, 2, 3, tzinfo=timezone.utc)
COLUMNS = (("id", "bigint"), ("note", "text"))


def b64key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def env(**extra: str) -> dict[str, str]:
    return {"BACKUP_MASTER_KEY": b64key(), "ROOT_MASTER_KEY_V1": b64key(), **extra}


def sample_sources() -> dict:
    table = Item("tables/t.copy", b"1\tone\n2\t\\N\n", COLUMNS)
    note = Item("notes/a.md", b"private-marker-text")
    return {Stream.AMB: lambda: [note], Stream.BDB: lambda: [table], Stream.HBC: lambda: [note, table]}


def make_runner(sink, cipher=None, sources=None) -> tuple[BackupRunner, StreamCipher]:
    cipher = cipher or StreamCipher.from_env(env())
    return BackupRunner(cipher, sink, sample_sources() if sources is None else sources, now=lambda: NOW), cipher


class MemorySink:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put(self, name: str, data: bytes) -> None:
        self.objects[name] = data

    def get(self, name: str) -> bytes:
        return self.objects[name]

    def names(self, prefix: str) -> list[str]:
        return sorted(n for n in self.objects if n.startswith(prefix))
