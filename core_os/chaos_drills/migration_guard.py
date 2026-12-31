"""Migration double-apply + rollback verifier over the repo's real migrations/ (read-only).

static_scan        forward-only rules + no transaction control inside a file
verify_double_apply apply all twice (+ each file a third time): schema fingerprint,
                   schema_migrations checksums and canary data must not change
verify_rollback    for every file and every statement boundary, run the file up to that
                   point, then fail: the rollback must leave the schema exactly as before
verify_checksums   recorded checksums match the files (drift = refuse)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..db import Database, apply_migrations, checksum, migration_files
from . import schema_fingerprint as fp
from .sql_split import is_tx_control, split_statements, without_bodies

CANARY = "drill-canary-account"
_DESTRUCTIVE = re.compile(r"^(DROP|TRUNCATE|DELETE)\b|\bALTER\s+TABLE\s+\S+\s+DROP\b", re.IGNORECASE)
_CREATE = re.compile(r"^CREATE\s+(?:UNIQUE\s+)?(TABLE|INDEX|SEQUENCE|SCHEMA)\s+(?!IF\s+NOT\s+EXISTS)", re.IGNORECASE)
_REPLACE = re.compile(r"^CREATE\s+(FUNCTION|TRIGGER|VIEW|PROCEDURE)\b", re.IGNORECASE)


class _InjectedFailure(Exception):
    pass


@dataclass
class GuardReport:
    files: list[str] = field(default_factory=list)
    statements: dict[str, int] = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)
    fingerprints: list[str] = field(default_factory=list)
    rollback_points: int = 0
    rollback_leaks: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        return "PASS" if not self.issues and not self.rollback_leaks else "FAIL"


def static_scan(paths: list[Path] | None = None) -> GuardReport:
    rep = GuardReport()
    for path in paths or migration_files():
        stmts = split_statements(path.read_text(encoding="utf-8"))
        rep.files.append(path.name)
        rep.statements[path.name] = len(stmts)
        for i, stmt in enumerate(stmts, 1):
            head = without_bodies(stmt).strip()
            where = f"{path.name}#{i}"
            if is_tx_control(stmt):
                rep.issues.append(f"{where}: transaction control breaks the rollback boundary")
            if _DESTRUCTIVE.search(head):
                rep.issues.append(f"{where}: destructive statement")
            if _CREATE.match(head):
                rep.issues.append(f"{where}: CREATE without IF NOT EXISTS")
            if _REPLACE.match(head):
                rep.issues.append(f"{where}: CREATE without OR REPLACE")
    return rep


def _fingerprint(db: Database) -> str:
    with db.session() as conn:
        return fp.digest(fp.snapshot(conn))


def verify_double_apply(db: Database) -> GuardReport:
    rep = static_scan()
    first = apply_migrations(db)
    rep.fingerprints.append(_fingerprint(db))
    with db.session() as conn:
        conn.execute("INSERT INTO account_pools (account_id, branch, platform) VALUES (%s,'drill','mail') "
                     "ON CONFLICT DO NOTHING", (CANARY,))
        before = conn.execute("SELECT version, checksum, applied_at FROM schema_migrations ORDER BY 1").fetchall()
    second = apply_migrations(db)
    rep.fingerprints.append(_fingerprint(db))
    for path in migration_files():                       # third pass, file by file
        with db.session() as conn:
            conn.execute(path.read_text(encoding="utf-8"))
    rep.fingerprints.append(_fingerprint(db))
    with db.session() as conn:
        after = conn.execute("SELECT version, checksum, applied_at FROM schema_migrations ORDER BY 1").fetchall()
        canary = conn.execute("SELECT count(*) AS n FROM account_pools WHERE account_id = %s",
                              (CANARY,)).fetchone()["n"]
        rep.counts = fp.counts(fp.snapshot(conn))
    if first != second:
        rep.issues.append("re-apply returned a different version list")
    if len(set(rep.fingerprints)) != 1:
        rep.issues.append("schema fingerprint changed on re-apply")
    if before != after:
        rep.issues.append("schema_migrations rows changed on re-apply")
    if canary != 1:
        rep.issues.append("re-apply lost data (canary row missing)")
    rep.issues += verify_checksums(db)
    return rep


def verify_checksums(db: Database) -> list[str]:
    with db.session() as conn:
        rows = {r["version"]: r["checksum"] for r in
                conn.execute("SELECT version, checksum FROM schema_migrations").fetchall()}
    files = {p.stem: checksum(p) for p in migration_files()}
    drift = [f"checksum drift: {v}" for v in sorted(files) if v in rows and rows[v] != files[v]]
    drift += [f"not applied: {v}" for v in sorted(set(files) - set(rows))]
    drift += [f"unknown version recorded: {v}" for v in sorted(set(rows) - set(files))]
    return drift


def verify_rollback(db: Database) -> GuardReport:
    """`db` must be an empty database. Applies files one by one, failing at every boundary first."""
    rep = static_scan()
    for path in migration_files():
        stmts = split_statements(path.read_text(encoding="utf-8"))
        base = _fingerprint(db)
        for cut in range(1, len(stmts) + 1):
            try:
                with db.session() as conn:
                    for stmt in stmts[:cut]:
                        conn.execute(stmt)
                    raise _InjectedFailure(f"{path.name}@{cut}")
            except _InjectedFailure:
                pass
            rep.rollback_points += 1
            if _fingerprint(db) != base:
                rep.rollback_leaks.append(f"{path.name}: partial objects left after failure at statement {cut}")
        with db.session() as conn:
            conn.execute(path.read_text(encoding="utf-8"))
            conn.execute("INSERT INTO schema_migrations (version, checksum) VALUES (%s,%s) "
                         "ON CONFLICT (version) DO NOTHING", (path.stem, checksum(path)))
    rep.fingerprints.append(_fingerprint(db))
    rep.issues += verify_checksums(db)
    return rep
