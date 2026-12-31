"""Build and verify a deterministic manifest: same files, same bytes, on any machine and in any order.

It holds paths, sizes and SHA-256 only: no time, host or commit. The digest finds accidental change; it is not a
signature, so anyone who can replace both the files and the manifest can make them agree.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping

from ..errors import CoreOSError

FORMAT = 1
VOLATILE = frozenset({"duration_ms", "started_at", "finished_at", "hostname", "workdir"})
COMMIT_SHA = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{7,64}\b|\b[0-9a-f]{12,64}\b", re.I)


class ManifestError(CoreOSError):
    """The manifest cannot be built, or the files do not match it."""


def canonical(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode()


def _path(name: str) -> str:
    pure = PurePosixPath(name)
    if not name or "\\" in name or pure.is_absolute() or ".." in pure.parts or pure.as_posix() != name or name == ".":
        raise ManifestError("unsafe artifact path")
    return name


def check_state_text(text: str) -> str:
    """STATE.md must not name a commit: committing the file would change that very SHA."""
    if COMMIT_SHA.search(text):
        raise ManifestError("STATE.md text contains a commit SHA")
    return text


def drill_output(result: Mapping[str, Any]) -> bytes:
    """A drill result without the fields that differ on every run, at any depth."""
    def clean(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {str(k): clean(v) for k, v in value.items() if k not in VOLATILE}
        return [clean(v) for v in value] if isinstance(value, (list, tuple)) else value
    return canonical(clean(result))


def build(files: Mapping[str, bytes]) -> bytes:
    if not files:
        raise ManifestError("no artifacts to index")
    entries = []
    for name in sorted(files):
        if PurePosixPath(_path(name)).name == "STATE.md":
            check_state_text(files[name].decode("utf-8", "replace"))
        entries.append({"path": name, "sha256": hashlib.sha256(files[name]).hexdigest(), "size": len(files[name])})
    return canonical({"format": FORMAT, "count": len(entries), "files": entries})


def verify(manifest: bytes, files: Mapping[str, bytes]) -> int:
    """Return the number of files if every one matches; otherwise say which kind of difference was found."""
    try:
        listed = {e["path"]: (e["sha256"], e["size"]) for e in json.loads(manifest)["files"]}
    except (ValueError, KeyError, TypeError):
        raise ManifestError("manifest is unreadable") from None
    if set(listed) != set(files):
        first = min(set(listed) ^ set(files))
        raise ManifestError(f"{'missing' if first in listed else 'unlisted'} file: {first}")
    changed = [n for n in sorted(files) if (hashlib.sha256(files[n]).hexdigest(), len(files[n])) != listed[n]]
    if changed:
        raise ManifestError(f"changed file: {changed[0]}")
    if build(files) != manifest:
        raise ManifestError("manifest is not in canonical form")
    return len(listed)


def read_artifacts(root: Path, patterns: Iterable[str] = ("docs/handoffs/*.md",)) -> dict[str, bytes]:
    """Regular files under root that match. Symlinks are refused, since they can point outside."""
    found = {}
    for path in {p for pattern in patterns for p in Path(root).glob(pattern)}:
        if path.is_symlink():
            raise ManifestError("artifact is a symlink")
        if path.is_file():
            found[path.relative_to(root).as_posix()] = path.read_bytes()
    return found


def state_lines(manifest: bytes) -> str:
    """Text for STATE.md: a count and where to look, with no hash in it."""
    count = json.loads(manifest)["count"]
    return check_state_text(f"- Handoff artifacts indexed: {count} (hashes are in the manifest file)\n")
