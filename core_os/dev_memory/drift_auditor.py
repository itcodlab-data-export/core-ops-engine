"""Static repo hygiene audit: python -m core_os.dev_memory.drift_auditor [ROOT]

ERROR: a .gitignore folder pattern that hides a Python package; STATE.md too long or holding a commit SHA.
WARN: a module of 150 lines or more. Exit 1 if there is any ERROR.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Iterable

from .render import COMMIT_SHA, STATE_MAX_LINES

MODULE_MAX_LINES = 150
SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache", ".wrangler"}
# Packages that arrive on their own branches: a trap for them must show before they are merged.
PLANNED_PACKAGES = ("core_os/backup_vault", "tests/backup_vault")


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    path: str
    line: int
    message: str


def python_files(root: Path) -> list[str]:
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        found += [(Path(folder) / f).relative_to(root).as_posix() for f in sorted(files) if f.endswith(".py")]
    return found


def audit_gitignore(text: str, packages: Iterable[str]) -> list[Finding]:
    """A pattern with no slash before its end matches at any depth, so `backups/` also hides a nested backups/ folder."""
    packages = sorted(set(packages))
    findings = []
    lines = [line.strip() for line in text.splitlines()]
    for number, line in enumerate(lines, 1):
        name = line.rstrip("/")
        if not name or line.startswith(("#", "!")) or "/" in name:
            continue
        reopened = {later[1:].strip("/") for later in lines[number:] if later.startswith("!")}
        hidden = [p for p in packages if any(fnmatch(part, name) for part in p.split("/")) and p not in reopened]
        if hidden:
            findings.append(Finding("ERROR", "UNANCHORED_IGNORE", ".gitignore", number,
                                    f"`{line}` hides {', '.join(f'{p}/' for p in hidden)}; use `/{name}/`"))
    return findings


def audit_state(text: str) -> list[Finding]:
    lines = text.splitlines()
    findings = [Finding("ERROR", "CIRCULAR_SHA", "STATE.md", n, "commit SHA in STATE.md")
                for n, line in enumerate(lines, 1) if COMMIT_SHA.search(line)]
    if len(lines) >= STATE_MAX_LINES:
        findings.append(Finding("ERROR", "STATE_TOO_LONG", "STATE.md", len(lines),
                                f"{len(lines)} lines; must be under {STATE_MAX_LINES}"))
    return findings


def audit(root: Path) -> list[Finding]:
    files = python_files(root)
    packages = {Path(f).parent.as_posix() for f in files} - {"."}
    findings = []
    if (root / ".gitignore").is_file():
        findings += audit_gitignore((root / ".gitignore").read_text(encoding="utf-8"), packages | set(PLANNED_PACKAGES))
    if (root / "STATE.md").is_file():
        findings += audit_state((root / "STATE.md").read_text(encoding="utf-8"))
    else:
        findings.append(Finding("ERROR", "STATE_MISSING", "STATE.md", 0, "STATE.md not found"))
    for name in files:
        count = len((root / name).read_text(encoding="utf-8").splitlines())
        if count >= MODULE_MAX_LINES:
            findings.append(Finding("WARN", "MODULE_TOO_LONG", name, count, f"{count} lines; target under 150"))
    return findings


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    findings = audit(Path(args[0]) if args else Path.cwd())
    for f in findings:
        print(f"{f.severity} {f.code} {f.path}:{f.line} {f.message}")
    print(f"drift_auditor: {len(findings)} finding(s)")
    return 1 if any(f.severity == "ERROR" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
