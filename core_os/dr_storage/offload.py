"""Backup sets: names, one-file container for a Drive slot, verified upload and age."""
from __future__ import annotations

import io
import re
import tarfile
from datetime import datetime, timezone
from typing import Iterable, Mapping, Protocol

from .errors import StorageError, StorageHttpError, StorageIntegrityError

STREAMS = ("AMB", "BDB", "HBC")
NAME = re.compile(r"(AMB|BDB|HBC)/((\d{8}T\d{6}Z)-[0-9a-f]{8})\.(bundle|manifest\.json)")


class Store(Protocol):
    def put(self, name: str, data: bytes) -> None: ...
    def get(self, name: str) -> bytes: ...
    def names(self, prefix: str) -> list[str]: ...


class MemoryStore:
    """Holds a set between encryption and upload, or after a slot is opened."""

    def __init__(self, files: Mapping[str, bytes] | None = None) -> None:
        self.files = dict(files or {})

    def put(self, name: str, data: bytes) -> None:
        if name in self.files:
            raise StorageError("object already exists")
        self.files[name] = data

    def get(self, name: str) -> bytes:
        if name not in self.files:
            raise StorageError("object not found")
        return self.files[name]

    def names(self, prefix: str) -> list[str]:
        return sorted(n for n in self.files if n.startswith(prefix))


def parse_name(name: str) -> tuple[str, str, datetime, str] | None:
    """(stream, backup_id, time, kind), or None for anything that is not a backup object."""
    match = NAME.fullmatch(name)
    if not match:
        return None
    try:
        when = datetime.strptime(match[3], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return match[1], match[2], when, match[4]


def pack_set(files: Mapping[str, bytes]) -> bytes:
    """Deterministic container. Refuses an incomplete set, so a full slot never gets a partial one."""
    present = {(p[0], p[3]) for p in map(parse_name, files) if p}
    if present != {(s, k) for s in STREAMS for k in ("bundle", "manifest.json")} or len(files) != 6:
        raise StorageError("a slot needs exactly one bundle and manifest for AMB, BDB and HBC")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(files[name]), 0o600
            tar.addfile(info, io.BytesIO(files[name]))
    return buf.getvalue()


def unpack_set(data: bytes) -> MemoryStore:
    store = MemoryStore()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for member in tar:
                if not member.isreg() or not parse_name(member.name):
                    raise StorageIntegrityError("slot holds an unexpected entry")
                store.put(member.name, tar.extractfile(member).read())
    except (tarfile.TarError, EOFError, OSError):
        raise StorageIntegrityError("slot is not a readable backup set") from None
    return store


def put_verified(store: Store, name: str, data: bytes) -> None:
    """Upload, read back, compare. An identical object left by an earlier attempt is accepted."""
    try:
        store.put(name, data)
    except StorageHttpError as exc:
        if exc.status != 412:
            raise
    if store.get(name) != data:
        raise StorageIntegrityError("stored object does not match the upload")


def upload_set(store: Store, files: Mapping[str, bytes]) -> int:
    """Bundles first, manifests last: a manifest always means a finished backup."""
    for name in sorted(files, key=lambda n: (n.endswith(".manifest.json"), n)):
        put_verified(store, name, files[name])
    return len(files)


def newest_age_hours(names: Iterable[str], now: datetime) -> float | None:
    """Age of the stream that is furthest behind. None if a stream has no finished backup."""
    newest: dict[str, datetime] = {}
    for parsed in map(parse_name, names):
        if parsed and parsed[3] == "manifest.json":
            newest[parsed[0]] = max(parsed[2], newest.get(parsed[0], parsed[2]))
    if set(newest) != set(STREAMS):
        return None
    return (now - min(newest.values())).total_seconds() / 3600
