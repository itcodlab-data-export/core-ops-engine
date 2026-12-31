"""Migration rehearsals against a scratch database: repeated applies, injected failure points,
forward + rollback, and recovery by re-applying. Each returns a machine-readable DriftVerdict.

Rollback here is a transaction rollback only: nothing is dropped, truncated or deleted, and the
migrations stay forward-only. Intended for throwaway test databases, never for a live Neon branch.
"""
from __future__ import annotations

from core_os.db import apply_migrations, migration_files
from core_os.migration_diff_guard.catalog_snapshot import snapshot, snapshot_db
from core_os.migration_diff_guard.schema_canonicalizer import DriftVerdict, canonicalize, diff
from core_os.migration_diff_guard.sql_statements import split_sql


class InjectedFailure(RuntimeError):
    """Raised on purpose at a failure point; never a real error."""


def statements_by_file() -> list[tuple[str, list[str]]]:
    return [(p.stem, split_sql(p.read_text(encoding="utf-8"))) for p in migration_files()]


def failure_points() -> list[tuple[str, int]]:
    """Every (file, k): fail after the first k statements of that file (k = 0 .. len-1)."""
    return [(name, k) for name, stmts in statements_by_file() for k in range(len(stmts))]


def canonical(db) -> dict[str, str]:
    return canonicalize(snapshot_db(db))


def repeated_applies(db, times: int = 3) -> list[DriftVerdict]:
    """Apply all migrations `times` times; every apply after the first must show NO_DRIFT."""
    apply_migrations(db)
    base = canonical(db)
    verdicts = []
    for _ in range(times - 1):
        apply_migrations(db)
        verdicts.append(diff(base, canonical(db)))
    return verdicts


def _prefix_files(name: str) -> list[tuple[str, list[str]]]:
    files = statements_by_file()
    names = [n for n, _ in files]
    return files[: names.index(name)]


def transactional_failure(db, name: str, k: int) -> DriftVerdict:
    """Earlier files applied; file `name` runs k statements in one transaction, then fails.
    The rollback must leave exactly the pre-file schema (no orphaned objects)."""
    for _, stmts in _prefix_files(name):
        with db.session() as conn:
            for s in stmts:
                conn.execute(s)
    before = canonical(db)
    stmts = dict(statements_by_file())[name]
    try:
        with db.session() as conn:
            for s in stmts[:k]:
                conn.execute(s)
            raise InjectedFailure(f"{name} after statement {k}")
    except InjectedFailure:
        pass
    return diff(before, canonical(db))


def autocommit_failure(db, name: str, k: int, reference: dict[str, str]) -> tuple[DriftVerdict, DriftVerdict]:
    """Statements committed one by one, stop after k. Returns (drift vs pre-file schema, drift vs
    the clean `reference` schema after a recovery re-apply). The second must be NO_DRIFT."""
    for _, stmts in _prefix_files(name):
        with db.session() as conn:
            for s in stmts:
                conn.execute(s)
    before = canonical(db)
    for s in dict(statements_by_file())[name][:k]:
        with db.session() as conn:
            conn.execute(s)
    partial = diff(before, canonical(db))
    apply_migrations(db)
    return partial, diff(reference, canonical(db))


def forward_rollback(db) -> DriftVerdict:
    """Apply every migration inside one transaction, snapshot, roll it back; the schema must
    return to exactly its pre-rehearsal state."""
    before = canonical(db)
    try:
        with db.session() as conn:
            for _, stmts in statements_by_file():
                for s in stmts:
                    conn.execute(s)
            if not canonicalize(snapshot(conn)):
                raise RuntimeError("forward apply produced an empty schema")
            raise InjectedFailure("rollback rehearsal")
    except InjectedFailure:
        pass
    return diff(before, canonical(db))
