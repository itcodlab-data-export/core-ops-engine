"""Deterministic SHA-256 manifest stored next to each sealed bundle.

The manifest is plaintext, so it holds only counts and hashes; item names stay inside the bundle.
Two layers protect it: manifest_sha256 catches corruption without any key, and the header fields are
the AES-GCM additional data, so an edited manifest with a recomputed hash still fails to decrypt.
"""
from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from typing import Any

from .crypto import BackupError

FORMAT = 1
ID_SHAPE = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{8}")
HEADER_FIELDS = ("format", "backup_id", "stream", "created_at", "item_count", "row_count", "index_sha256")
FIELDS = {*HEADER_FIELDS, "bundle_size", "bundle_sha256", "manifest_sha256"}


class Stream(str, Enum):
    AMB = "AMB"  # memory snapshot
    BDB = "BDB"  # canonical database dump
    HBC = "HBC"  # whole-system bundle


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def object_names(stream: Stream, backup_id: str) -> tuple[str, str]:
    if not ID_SHAPE.fullmatch(backup_id):
        raise BackupError("bad backup_id")
    base = f"{Stream(stream).value}/{backup_id}"
    return f"{base}.bundle", f"{base}.manifest.json"


def make_header(stream: Stream, backup_id: str, created_at: str, items: int, rows: int, index_sha256: str) -> dict:
    object_names(stream, backup_id)
    return dict(zip(HEADER_FIELDS, (FORMAT, backup_id, Stream(stream).value, created_at, items, rows, index_sha256)))


def header_aad(manifest: dict) -> bytes:
    return canonical({name: manifest[name] for name in HEADER_FIELDS})


def build(header: dict, sealed: bytes) -> bytes:
    body = {**header, "bundle_size": len(sealed), "bundle_sha256": sha256(sealed)}
    return canonical({**body, "manifest_sha256": sha256(canonical(body))})


def parse(raw: bytes) -> dict:
    """Parse a stored manifest; any changed byte fails here."""
    try:
        manifest = json.loads(raw)
    except ValueError:
        raise BackupError("manifest is not valid JSON") from None
    if not isinstance(manifest, dict) or set(manifest) != FIELDS or manifest["format"] != FORMAT:
        raise BackupError("manifest has unexpected fields or format")
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    if canonical(manifest) != raw or sha256(canonical(body)) != manifest["manifest_sha256"]:
        raise BackupError("manifest checksum mismatch")
    return manifest


def verify(raw: bytes, sealed: bytes, stream: Stream, backup_id: str) -> dict:
    """Check the manifest, its identity and the sealed bundle. No key needed."""
    manifest = parse(raw)
    if (manifest["stream"], manifest["backup_id"]) != (Stream(stream).value, backup_id):
        raise BackupError("manifest belongs to another backup")
    if manifest["bundle_size"] != len(sealed):
        raise BackupError(f"bundle size mismatch: expected {manifest['bundle_size']}, got {len(sealed)}")
    if manifest["bundle_sha256"] != sha256(sealed):
        raise BackupError("bundle checksum mismatch")
    return manifest
