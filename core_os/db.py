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


STATEMENT_TIMEOUT_MS = 15_000  # same bound as db_repositories.connection_pool; lock waits count too
MAX_STATEMENT_TIMEOUT_MS = 600_000


class Database:
    def __init__(self, dsn: str, connect_timeout: int = 10, *, statement_timeout_ms: int = STATEMENT_TIMEOUT_MS) -> None:
        if (type(statement_timeout_ms) is not int or not 0 < statement_timeout_ms <= MAX_STATEMENT_TIMEOUT_MS):
            raise ValueError("statement_timeout_ms must be an int in 1..600000")
        self._dsn = dsn
        self._connect_timeout = connect_timeout
        self._statement_timeout_ms = statement_timeout_ms

    def __repr__(self) -> str:  # never print the DSN (may hold a password)
        return "Database(dsn=[REDACTED])"

    @contextmanager
    def session(self, *, snapshot: bool = False) -> Iterator[psycopg.Connection]:
        """One short transaction; commit on success, rollback on error, always close.

        snapshot=True: one REPEATABLE READ, READ ONLY transaction (backups), bounded by MAX_STATEMENT_TIMEOUT_MS.
        """
        conn = psycopg.connect(self._dsn, connect_timeout=self._connect_timeout, row_factory=dict_row)
        try:
            if snapshot:
                conn.isolation_level, conn.read_only = psycopg.IsolationLevel.REPEATABLE_READ, True
            limit = MAX_STATEMENT_TIMEOUT_MS if snapshot else self._statement_timeout_ms
            with conn.transaction():
                # transaction-local: a stuck statement or lock wait is cancelled instead of pinning the connection
                conn.execute("SELECT set_config('statement_timeout', %s, TRUE)", (str(limit),))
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
