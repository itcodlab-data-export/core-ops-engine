"""What the scorecard looks at: the export's files, its git log and the result of the strict hygiene run."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from ..errors import CoreOSError

GIT_LOG_FORMAT = "%H%x09%P%x09%ae%x09%ce"  # git log --all --format=<this>
_SKIP = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "dist", ".wrangler", ".next"}
MAX_TEXT = 5_000_000


class SnapshotReadError(CoreOSError):
    """The evidence cannot be read, so it proves nothing."""


@dataclass(frozen=True)
class Commit:
    sha: str
    parents: tuple[str, ...]
    author_email: str
    committer_email: str


@dataclass(frozen=True)
class ExportSnapshot:
    files: Mapping[str, str]  # path -> text
    commits: tuple[Commit, ...] | None = None  # None: no log was given
    hygiene_run: tuple[int, int] | None = None  # (tests, not passed) of the strict run, None: not given


def parse_git_log(text: str) -> tuple[Commit, ...]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        parts = line.split("\t")
        if len(parts) != 4 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", parts[0]):
            raise SnapshotReadError(f"git log line {n} is not in the expected format")
        out.append(Commit(parts[0], tuple(parts[1].split()), parts[2].lower(), parts[3].lower()))
    return tuple(out)


def parse_junit(text: str) -> tuple[int, int]:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise SnapshotReadError("unexpected declaration in the test report")
    try:
        root = ET.fromstring(text)
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        count = lambda name: sum(int(s.get(name, 0)) for s in suites)  # noqa: E731
        return count("tests"), count("failures") + count("errors") + count("skipped")
    except (ET.ParseError, ValueError):
        raise SnapshotReadError("the test report is not readable") from None


def read_files(root: Path) -> dict[str, str]:
    """Every file of the export as text. Read only; links are refused because they can point outside."""
    out = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if _SKIP & set(rel.parts):
            continue
        if path.is_symlink():
            raise SnapshotReadError(f"{rel.as_posix()} is a link")
        if path.is_file():
            if path.stat().st_size > MAX_TEXT:
                raise SnapshotReadError(f"{rel.as_posix()} is too large to check")
            out[rel.as_posix()] = path.read_bytes().replace(b"\0", b"").decode("utf-8", "replace")
    return out
