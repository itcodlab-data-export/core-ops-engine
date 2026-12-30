"""Automated restore verification: prove that a stored backup really opens and is complete.

fetch -> verify manifest -> decrypt -> extract to a private temp folder -> validate schema and rows -> wipe.
Any failed step, including the wipe, makes the drill fail. Nothing is written to the sink or a database.
Wiping overwrites each file before deleting it; on SSD or copy-on-write disks the old blocks may survive,
so run drills on throwaway machines such as CI runners.
"""
from __future__ import annotations

import os
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import archive, manifest
from .crypto import BackupError, StreamCipher
from .manifest import Stream
from .runner import safe_error
from .sinks import Sink

STEPS = ("fetch", "verify_manifest", "decrypt", "extract", "validate", "wipe")


@dataclass
class RestoreDrillResult:
    stream: str
    backup_id: str | None = None
    created_at: str | None = None
    passed: bool = False
    steps: dict[str, str] = field(default_factory=lambda: dict.fromkeys(STEPS, "NOT_RUN"))
    items: int = 0
    rows: int = 0
    error: str | None = None
    duration_ms: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


def latest_backup_id(sink: Sink, stream: Stream) -> str:
    suffix = ".manifest.json"
    prefix = f"{Stream(stream).value}/"
    ids = [n[len(prefix):-len(suffix)] for n in sink.names(prefix) if n.endswith(suffix)]
    if not ids:
        raise BackupError("no finished backup found")
    return max(ids)


def wipe(folder: Path) -> None:
    for path in folder.rglob("*"):
        if path.is_file() and not path.is_symlink():
            with open(path, "r+b") as handle:
                remaining = path.stat().st_size
                while remaining > 0:
                    remaining -= handle.write(bytes(min(remaining, 1 << 20)))
                handle.flush()
                os.fsync(handle.fileno())
    shutil.rmtree(folder)


def _verify(result: RestoreDrillResult, cipher: StreamCipher, sink: Sink, stream: Stream, folder: Path) -> None:
    def step(name: str, action):
        result.steps[name] = "FAIL"  # replaced only when the action returns
        value = action()
        result.steps[name] = "PASS"
        return value

    def fetch() -> tuple[bytes, bytes]:
        result.backup_id = result.backup_id or latest_backup_id(sink, stream)
        bundle_name, manifest_name = manifest.object_names(stream, result.backup_id)
        return sink.get(manifest_name), sink.get(bundle_name)

    def validate() -> None:
        index = archive.load_index(folder, info["index_sha256"])
        result.items, result.rows = archive.validate(folder, index)
        if (result.items, result.rows) != (info["item_count"], info["row_count"]):
            raise BackupError("item or row total does not match the manifest")

    raw, sealed = step("fetch", fetch)
    info = step("verify_manifest", lambda: manifest.verify(raw, sealed, stream, result.backup_id))
    result.created_at = info["created_at"]
    packed = step("decrypt", lambda: cipher.open(sealed, manifest.header_aad(info)))
    step("extract", lambda: archive.extract(packed, folder))
    step("validate", validate)


def run_drill(cipher: StreamCipher, sink: Sink, stream: Stream, backup_id: str | None = None,
              workdir: Path | None = None) -> RestoreDrillResult:
    """Drill one backup (the newest finished one by default). Reports failure instead of raising."""
    stream = Stream(stream)
    result = RestoreDrillResult(stream.value, backup_id)
    started = time.monotonic()
    folder = Path(tempfile.mkdtemp(prefix="core-os-drill-", dir=workdir))  # mode 0700
    try:
        _verify(result, cipher, sink, stream, folder)
    except Exception as exc:
        result.error = safe_error(exc)
    finally:
        try:
            wipe(folder)
            result.steps["wipe"] = "PASS"
        except OSError as exc:
            result.steps["wipe"] = "FAIL"
            result.error = result.error or f"workspace not wiped ({type(exc).__name__})"
    result.passed = all(status == "PASS" for status in result.steps.values())
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result


def drill_all(cipher: StreamCipher, sink: Sink, workdir: Path | None = None) -> dict[Stream, RestoreDrillResult]:
    return {stream: run_drill(cipher, sink, stream, workdir=workdir) for stream in Stream}
