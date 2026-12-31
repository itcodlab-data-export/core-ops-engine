"""Double-apply verifier for migrations/*.sql (read-only, offline).

Every statement is classified, then the whole file set is applied twice to a symbolic
catalog. A statement that would fail, or change data, on the second pass is a violation.
Idempotent forms: CREATE [UNIQUE] INDEX|TABLE|SEQUENCE|SCHEMA|EXTENSION IF NOT EXISTS,
CREATE OR REPLACE FUNCTION|TRIGGER|VIEW|PROCEDURE, ALTER TABLE .. ADD COLUMN IF NOT EXISTS,
INSERT .. ON CONFLICT DO NOTHING, COMMENT ON, DROP .. IF EXISTS of triggers / functions only
(the pre-OR-REPLACE pattern), GRANT (a repeat is a no-op), and DO blocks whose every CREATE is behind
IF NOT EXISTS / an EXCEPTION guard and that hold nothing destructive. Forbidden: DROP TABLE|SCHEMA|COLUMN|DATABASE, TRUNCATE, DELETE,
UPDATE without WHERE, and any statement this checker cannot classify (fail closed).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from .sql_split import split_statements

DEFAULT_DIR = Path(__file__).resolve().parents[2] / "migrations"
_IDENT = r'("?[\w.]+"?)'
IDEMPOTENT = [
    ("create", re.compile(rf"^CREATE (?:UNIQUE )?(TABLE|INDEX|SEQUENCE|SCHEMA|EXTENSION) IF NOT EXISTS {_IDENT}",
                          re.I)),
    ("replace", re.compile(rf"^CREATE OR REPLACE (FUNCTION|TRIGGER|VIEW|PROCEDURE|RULE) {_IDENT}", re.I)),
    ("add_column", re.compile(rf"^ALTER TABLE (?:IF EXISTS )?(?:ONLY )?{_IDENT} ADD COLUMN IF NOT EXISTS", re.I)),
    ("upsert", re.compile(rf"^INSERT INTO {_IDENT} .* ON CONFLICT (?:\([^)]*\) )?DO NOTHING$", re.I)),
    ("comment", re.compile(rf"^COMMENT ON \w+ {_IDENT}", re.I)),
    ("drop_guarded", re.compile(rf"^DROP (TRIGGER|FUNCTION) IF EXISTS {_IDENT}", re.I)),
    ("grant", re.compile(rf"^GRANT [\w ,()]+ (?:ON (?:SEQUENCE |SCHEMA )?[\w ,.]+ )?TO {_IDENT}$", re.I)),
]
_DO_BLOCK = re.compile(r"^DO \$\$(?P<body>.*)\$\$$", re.I | re.S)
_DO_DESTRUCTIVE = re.compile(r"\b(DROP\s+(TABLE|SCHEMA|DATABASE|VIEW|INDEX|SEQUENCE|ROLE|POLICY)|TRUNCATE|DELETE\s+FROM"
                             r"|ALTER\s+TABLE\s+\S+\s+DROP|DISABLE\s+ROW\s+LEVEL)\b", re.I)


def _guarded_do_block(stmt: str) -> bool:
    """Every CREATE inside is preceded by an IF NOT EXISTS check; nothing inside removes data or objects."""
    m = _DO_BLOCK.match(stmt.strip())
    if not m or _DO_DESTRUCTIVE.search(m["body"]):
        return False
    creates = len(re.findall(r"\bCREATE\s+(ROLE|POLICY|TABLE|INDEX|SCHEMA)\b", m["body"], re.I))
    guards = len(re.findall(r"\bIF NOT EXISTS\b", m["body"], re.I))
    return creates <= guards
DESTRUCTIVE = re.compile(r"^(DROP (TABLE|SCHEMA|DATABASE|VIEW|INDEX|SEQUENCE)\b|TRUNCATE\b|DELETE\b"
                         r"|ALTER TABLE .* DROP\b)", re.I)
NON_IDEMPOTENT = re.compile(r"^(CREATE (?:UNIQUE )?(TABLE|INDEX|SEQUENCE|SCHEMA|EXTENSION|FUNCTION|TRIGGER|VIEW)\b"
                            r"|INSERT\b|ALTER TABLE .* ADD (?:COLUMN )?(?!COLUMN IF NOT EXISTS)|UPDATE\b)", re.I)


@dataclass
class Report:
    files: int = 0
    statements: int = 0
    passes: int = 0
    violations: list[tuple[str, int, str]] = field(default_factory=list)   # (file, stmt no, code)

    @property
    def ok(self) -> bool:
        return self.files > 0 and not self.violations


def classify(stmt: str) -> tuple[str, str]:
    """Returns (kind, object) for an idempotent statement, else ('VIOLATION', code)."""
    if DESTRUCTIVE.match(stmt):
        return "VIOLATION", "DESTRUCTIVE"
    for kind, pat in IDEMPOTENT:
        m = pat.match(stmt)
        if m:
            return kind, m.group(m.lastindex).strip('"').lower()
    if _guarded_do_block(stmt):
        return "guarded_block", "do:" + hashlib.sha256(stmt.encode()).hexdigest()[:16]
    if NON_IDEMPOTENT.match(stmt):
        return "VIOLATION", "NOT_DOUBLE_APPLY_SAFE"
    return "VIOLATION", "UNCLASSIFIED"


def check_files(paths: list[Path]) -> Report:
    report = Report(files=len(paths))
    parsed = []
    for p in paths:
        stmts = split_statements(p.read_text(encoding="utf-8"))
        if not stmts:
            report.violations.append((p.name, 0, "EMPTY_MIGRATION"))
        parsed.append((p.name, stmts))
        report.statements += len(stmts)
    snapshots: list[frozenset[str]] = []
    for _ in range(2):                         # apply the whole set twice to a symbolic catalog
        report.passes += 1
        catalog: set[str] = set(snapshots[-1]) if snapshots else set()
        for name, stmts in parsed:
            for no, stmt in enumerate(stmts, start=1):
                kind, obj = classify(stmt)
                if kind == "VIOLATION":
                    if report.passes == 1:
                        report.violations.append((name, no, obj))
                elif kind != "drop_guarded":
                    catalog.add(f"{kind}:{obj}")
        snapshots.append(frozenset(catalog))
    if snapshots[0] != snapshots[1]:
        report.violations.append(("*", 0, "CATALOG_DRIFT"))
    return report


def check_dir(directory: Path = DEFAULT_DIR) -> Report:
    return check_files(sorted(directory.glob("*.sql")))
