"""Rollback boundary guard (CORE-026).

Contract: an app release rolls back by redeploying the previous build. The database never
rolls back: it moves forward with a new fix migration, or is restored from an encrypted backup.
So every migration file must be
  - named NNN_snake_name.sql, numbered 001, 002, ... with no gap and no duplicate
  - non-empty after comments are stripped
  - free of down / rollback sections and of its own BEGIN / COMMIT / ROLLBACK
    (apply_migrations wraps each file in one transaction)
  - free of secrets and PII (credentials in URLs, key material, e-mail addresses, phone numbers)
And an app may only roll back to a build whose required schema is <= the applied schema.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .double_apply_checker import DEFAULT_DIR
from .sql_split import split_statements

NAME_RE = re.compile(r"^(\d{3})_[a-z0-9_]+\.sql$")
DOWN_RE = re.compile(r"(?im)^\s*--\s*\+?(migrate\s+)?down\b|\bdown\s+migration\b")
TX_RE = re.compile(r"^(BEGIN|COMMIT|ROLLBACK|START TRANSACTION|END)\b", re.I)
SECRET_RES = (
    re.compile(r"postgres(?:ql)?://[^\s:/@]+:[^\s@]+@"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|secret|api_key|token)\s*=\s*'[^']{6,}'"),
    re.compile(r"\b(?:gh[pousr]_|github_pat_|sk-|xox[abpr]-|AKIA)[A-Za-z0-9_\-]{12,}"),
)
PII_RES = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}"),
    re.compile(r"(?<![\w-])\+?\d[\d \-]{9,}\d(?![\w-])"),
)


@dataclass
class BoundaryReport:
    versions: list[int] = field(default_factory=list)
    violations: list[tuple[str, str]] = field(default_factory=list)   # (file, code)

    @property
    def ok(self) -> bool:
        return bool(self.versions) and not self.violations

    @property
    def head(self) -> int:
        return max(self.versions) if self.versions else 0


def check_files(paths: list[Path]) -> BoundaryReport:
    rep = BoundaryReport()
    if not paths:
        rep.violations.append(("*", "NO_MIGRATIONS"))
    for p in sorted(paths, key=lambda x: x.name):
        m = NAME_RE.match(p.name)
        if not m:
            rep.violations.append((p.name, "BAD_NAME"))
            continue
        rep.versions.append(int(m.group(1)))
        text = p.read_text(encoding="utf-8")
        stmts = split_statements(text)
        if not stmts:
            rep.violations.append((p.name, "EMPTY"))
        if DOWN_RE.search(text):
            rep.violations.append((p.name, "DOWN_SECTION"))
        if any(TX_RE.match(s) for s in stmts):
            rep.violations.append((p.name, "OWN_TRANSACTION_CONTROL"))
        if any(r.search(text) for r in SECRET_RES):
            rep.violations.append((p.name, "SECRET"))
        if any(r.search(text) for r in PII_RES):
            rep.violations.append((p.name, "PII"))
    if len(set(rep.versions)) != len(rep.versions):
        rep.violations.append(("*", "DUPLICATE_NUMBER"))
    if sorted(set(rep.versions)) != list(range(1, len(set(rep.versions)) + 1)):
        rep.violations.append(("*", "NUMBERING_GAP"))
    return rep


def check_dir(directory: Path = DEFAULT_DIR) -> BoundaryReport:
    return check_files(sorted(directory.glob("*.sql")))


def app_rollback_allowed(target_requires_schema: int, applied_schema: int) -> tuple[bool, str]:
    """Rolling the app back never rolls the schema back. The older build must run on the
    schema already applied (forward-compatible); otherwise ship a forward fix or restore."""
    for v in (target_requires_schema, applied_schema):
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            return False, "SCHEMA_VERSION_UNKNOWN"
    if target_requires_schema > applied_schema:
        return False, "TARGET_NEEDS_NEWER_SCHEMA"
    return True, "APP_ROLLBACK_OK_SCHEMA_STAYS"
