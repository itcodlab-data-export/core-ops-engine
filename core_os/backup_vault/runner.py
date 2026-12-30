"""Backup orchestrator. Streams are independent: one failing never stops the others.

Order per stream: source -> pack -> seal -> put bundle -> read back and verify -> put manifest.
The manifest goes last, so a bundle without one is an unfinished backup and is never picked for restore.
"""
from __future__ import annotations

import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping

from . import archive, manifest
from .crypto import BackupError, StreamCipher
from .manifest import Stream
from .sinks import Sink
from .sources import Source


@dataclass(frozen=True)
class BackupReport:
    stream: str
    ok: bool
    backup_id: str | None = None
    items: int = 0
    rows: int = 0
    bundle_bytes: int = 0
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def safe_error(exc: Exception) -> str:
    """Our own messages are safe to show; a driver or SDK message may hold a DSN, URL or row data."""
    return str(exc) if isinstance(exc, BackupError) else type(exc).__name__


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BackupRunner:
    def __init__(self, cipher: StreamCipher, sink: Sink, sources: Mapping[Stream, Source],
                 now: Callable[[], datetime] = _utcnow) -> None:
        self._cipher, self._sink, self._now = cipher, sink, now
        self._sources = dict(sources)

    def _backup(self, stream: Stream) -> BackupReport:
        source = self._sources.get(stream)
        if source is None:
            raise BackupError("no source configured for this stream")
        packed, index, items, rows = archive.pack(source())
        now = self._now().astimezone(timezone.utc)
        backup_id = f"{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"
        header = manifest.make_header(stream, backup_id, now.isoformat(timespec="seconds"), items, rows,
                                      manifest.sha256(index))
        sealed = self._cipher.seal(packed, manifest.header_aad(header))
        raw = manifest.build(header, sealed)
        bundle_name, manifest_name = manifest.object_names(stream, backup_id)
        self._sink.put(bundle_name, sealed)
        manifest.verify(raw, self._sink.get(bundle_name), stream, backup_id)
        self._sink.put(manifest_name, raw)
        return BackupReport(stream.value, True, backup_id, items, rows, len(sealed))

    def run(self, stream: Stream) -> BackupReport:
        stream = Stream(stream)
        try:
            return self._backup(stream)
        except Exception as exc:
            return BackupReport(stream.value, False, error=safe_error(exc))

    def run_all(self) -> dict[Stream, BackupReport]:
        """All three streams, always. A stream without a source is reported as failed, not left out."""
        return {stream: self.run(stream) for stream in Stream}
