"""Reproducible checksum manifests for D4 handoff artifacts and Master Shift mount notes.

Same files + same notes = same manifest bytes and seal, on any machine (CRLF is read as LF, entries
are sorted). Paths must be plain relative files inside the root: no absolute path, no '..', no
symlink. Mount notes are short single lines that must pass the public-hygiene scan.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

from ..channel_governance import hygiene

VERSION = 1
MAX_NOTE = 200
D4_ULTRA_DIRS = ("core_os/channel_governance", "core_os/onboarding_verifier", "core_os/cluster_contracts",
                 "tests/ultra_d4_governance")
D4_ULTRA_REPORT = "docs/handoffs/d4_ultra_report.md"


@dataclass(frozen=True)
class Manifest:
    entries: tuple  # ((path, sha256, size), ...), sorted by path
    notes: tuple
    seal: str

    def to_json(self) -> str:
        return json.dumps({"entries": [list(e) for e in self.entries], "notes": list(self.notes),
                           "seal": self.seal, "version": VERSION}, sort_keys=True, indent=1) + "\n"


def _seal(entries: tuple, notes: tuple) -> str:
    body = json.dumps({"entries": [list(e) for e in entries], "notes": list(notes), "version": VERSION},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def _clean_rel(rel: object) -> str:
    if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/"):
        raise ValueError("artifact path must be a relative posix path")
    parts = PurePosixPath(rel).parts
    if ".." in parts or "." in parts or rel != PurePosixPath(rel).as_posix():
        raise ValueError("artifact path must not escape the root")
    return rel


def _entry(root: Path, rel: str) -> tuple:
    path = root / rel
    if path.is_symlink() or not path.is_file() or root.resolve() not in path.resolve().parents:
        raise ValueError("artifact must be a regular file inside the root")
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return rel, hashlib.sha256(data).hexdigest(), len(data)


def _clean_notes(notes: Iterable[str]) -> tuple:
    out = []
    for n in notes:
        if not isinstance(n, str) or not n.strip() or len(n) > MAX_NOTE or "\n" in n or "\r" in n:
            raise ValueError("mount note must be one short line")
        if hygiene.scan_text(n):
            raise ValueError("mount note fails the hygiene scan")
        out.append(n.strip())
    return tuple(out)


def build_manifest(root: Path, paths: Iterable[str], notes: Iterable[str] = ()) -> Manifest:
    root = Path(root)
    rels = sorted({_clean_rel(p) for p in paths})
    if not rels:
        raise ValueError("manifest needs at least one artifact")
    entries = tuple(_entry(root, r) for r in rels)
    clean = _clean_notes(notes)
    return Manifest(entries, clean, _seal(entries, clean))


def from_json(text: str) -> Manifest:
    try:
        raw = json.loads(text)
        entries = tuple((str(p), str(h), int(n)) for p, h, n in raw["entries"])
        notes, seal = tuple(raw["notes"]), raw["seal"]
        ok = raw["version"] == VERSION and isinstance(seal, str)
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("manifest JSON malformed") from exc
    if not ok or seal != _seal(entries, notes):
        raise ValueError("manifest seal mismatch")
    return Manifest(entries, notes, seal)


def verify_manifest(root: Path, manifest: Manifest) -> list[str]:
    """Compare a manifest with the files on disk; empty list = identical."""
    if manifest.seal != _seal(manifest.entries, manifest.notes):
        return ["manifest: seal mismatch"]
    out = []
    for rel, digest, size in manifest.entries:
        try:
            if _entry(Path(root), _clean_rel(rel))[1:] != (digest, size):
                out.append(f"{rel}: changed")
        except ValueError:
            out.append(f"{rel}: missing or not a regular file")
    return out


def d4_ultra_paths(root: Path) -> list[str]:
    """Every tracked-looking D4-ULTRA artifact under root (no caches), sorted."""
    root = Path(root)
    found = [p for d in D4_ULTRA_DIRS for p in (root / d).rglob("*")
             if p.is_file() and not p.is_symlink() and "__pycache__" not in p.parts and p.suffix != ".pyc"]
    if (root / D4_ULTRA_REPORT).is_file():
        found.append(root / D4_ULTRA_REPORT)
    return sorted(p.relative_to(root).as_posix() for p in found)
