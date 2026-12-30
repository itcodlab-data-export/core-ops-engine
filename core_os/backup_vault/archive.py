"""Plaintext archive format: deterministic tar.gz with an index of per-item checksums.

Tables are PostgreSQL COPY text: one line per row, tab between columns, so rows and columns can be
counted without a database and the data loads again with COPY ... FROM STDIN.
"""
from __future__ import annotations

import gzip
import io
import json
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

from .crypto import BackupError
from .manifest import canonical, sha256

INDEX = "index.json"
DATA = "data/"


@dataclass(frozen=True)
class Item:
    name: str
    data: bytes
    columns: tuple[tuple[str, str], ...] | None = None  # (name, type); None = plain file

    @property
    def rows(self) -> int:
        return self.data.count(b"\n") if self.columns else 0


def check_name(name: str) -> str:
    path = PurePosixPath(name)
    if (not name or "\\" in name or "\0" in name or ":" in name or path.is_absolute() or ".." in path.parts
            or path.as_posix() != name or name == "."):
        raise BackupError("unsafe item name")
    return name


def _entry(item: Item) -> dict:
    entry = {"name": check_name(item.name), "size": len(item.data), "sha256": sha256(item.data)}
    if item.columns is not None:
        columns = [list(c) for c in item.columns]
        entry.update(columns=columns, schema_sha256=sha256(canonical(columns)), rows=item.rows)
    return entry


def pack(items: Iterable[Item]) -> tuple[bytes, bytes, int, int]:
    """Return (archive, index bytes, item count, row count). Same items give the same bytes."""
    ordered = sorted(items, key=lambda i: i.name)
    if not ordered:
        raise BackupError("source produced no items: refusing an empty backup")
    if len({i.name for i in ordered}) != len(ordered):
        raise BackupError("duplicate item name")
    index = canonical([_entry(i) for i in ordered])
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for name, data in [(INDEX, index), *((DATA + i.name, i.data) for i in ordered)]:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue(), index, len(ordered), sum(i.rows for i in ordered)


def extract(archive: bytes, dest: Path) -> None:
    """Write regular files only, each inside dest."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for member in tar:
                if not member.isreg():
                    raise BackupError("archive holds a non-regular entry")
                target = dest / check_name(member.name)
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with open(target, "xb") as out:
                    out.write(tar.extractfile(member).read())
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BackupError(f"archive cannot be extracted ({type(exc).__name__})") from None


def load_index(dest: Path, expected_sha256: str) -> list[dict]:
    raw = (dest / INDEX).read_bytes() if (dest / INDEX).is_file() else b""
    if sha256(raw) != expected_sha256:
        raise BackupError("index checksum mismatch")
    return json.loads(raw)


def validate(dest: Path, index: list[dict]) -> tuple[int, int]:
    """Recheck every extracted item: file set, bytes, schema, row count, columns per row."""
    found = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()}
    if found != {INDEX, *(DATA + e["name"] for e in index)}:
        raise BackupError("extracted files do not match the index")
    rows = 0
    for number, entry in enumerate(index):
        data = (dest / (DATA + entry["name"])).read_bytes()
        if len(data) != entry["size"] or sha256(data) != entry["sha256"]:
            raise BackupError(f"item {number}: data checksum mismatch")
        if "columns" not in entry:
            continue
        if sha256(canonical(entry["columns"])) != entry["schema_sha256"]:
            raise BackupError(f"item {number}: schema checksum mismatch")
        lines = data.split(b"\n")
        if lines.pop() != b"" or len(lines) != entry["rows"]:
            raise BackupError(f"item {number}: row count mismatch")
        if any(line.count(b"\t") != len(entry["columns"]) - 1 for line in lines):
            raise BackupError(f"item {number}: a row does not fit the schema")
        rows += len(lines)
    return len(index), rows
