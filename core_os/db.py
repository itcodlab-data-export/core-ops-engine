"""Neon access: short sessions only (Claim-All-Then-Close).

Every call opens one connection, runs one short transaction and closes it.
No pool is kept open while external work runs, so Neon can auto-suspend.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg
from psycopg.rows import dict_row

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


class Database:
    def __init__(self, dsn: str, connect_timeout: int = 10) -> None:
        self._dsn = dsn
        self._connect_timeout = connect_timeout

    def __repr__(self) -> str:  # never print the DSN (may hold a password)
        return "Database(dsn=[REDACTED])"

    @contextmanager
    def session(self) -> Iterator[psycopg.Connection]:
        """One short transaction; commit on success, rollback on error, always close."""
        conn = psycopg.connect(self._dsn, connect_timeout=self._connect_timeout, row_factory=dict_row)
        try:
            with conn.transaction():
                yield conn
        finally:
            conn.close()


def migration_files() -> list[Path]:
    return sorted(MIGRATIONS_DIR.glob("*.sql"))


def checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def apply_migrations(db: Database) -> list[str]:
    """Apply every migration file. Files are IF NOT EXISTS, so re-applying is a no-op.

    Returns versions applied in this call (a second call re-runs the SQL safely and
    returns the same list; the schema_migrations checksum must stay identical).
    """
    applied = []
    for path in migration_files():
        version = path.stem
        digest = checksum(path)
        with db.session() as conn:
            conn.execute(path.read_text(encoding="utf-8"))
            row = conn.execute(
                "SELECT checksum FROM schema_migrations WHERE version = %s", (version,)
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)",
                    (version, digest),
                )
            elif row["checksum"] != digest:
                raise RuntimeError(f"migration {version} changed after apply (checksum drift)")
        applied.append(version)
    return applied
