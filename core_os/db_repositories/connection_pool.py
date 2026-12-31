"""Short-lived Neon connections (Claim-All-Then-Close).

There is deliberately no idle pool: a parked connection would keep Neon awake and burn compute.
Each block opens one connection, runs one transaction and closes it. Only connecting is
retried; a statement or commit never is, because its first attempt may have taken effect.
SQL is always a literal string with bound parameters.
"""
from __future__ import annotations

import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Mapping

import psycopg
from psycopg.rows import dict_row

from core_os.tenant_guard.rls_context import check_tenant_id, tenant_transaction

from .errors import RepositoryNotConfiguredError, RepositoryUnavailableError

DSN_ENV = "NEON_DSN"
CONNECT_TIMEOUT_S = 10
STATEMENT_TIMEOUT_MS = 15_000
ATTEMPTS = 3
BACKOFF_S = 0.5
SCHEMA_DIR = Path(__file__).resolve().parents[2] / "migrations"
CONTROL_SCHEMA = ("003_control_plane", "004_control_plane_rls")  # also applied by core_os.db.apply_migrations


class NeonConnections:
    def __init__(self, dsn: str | None, *, connect: Callable[..., psycopg.Connection] = psycopg.connect,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if not dsn or not dsn.strip():
            raise RepositoryNotConfiguredError("DATABASE_NOT_CONFIGURED")
        self._dsn, self._connect, self._sleep = dsn, connect, sleep

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "NeonConnections":
        return cls((os.environ if env is None else env).get(DSN_ENV))

    def __repr__(self) -> str:
        return "NeonConnections(dsn=[REDACTED])"

    def _open(self) -> psycopg.Connection:
        for attempt in range(ATTEMPTS):
            try:
                # prepare_threshold=None: prepared statements do not survive a transaction-mode pooler
                return self._connect(self._dsn, connect_timeout=CONNECT_TIMEOUT_S, autocommit=True,
                                     prepare_threshold=None, row_factory=dict_row)
            except psycopg.OperationalError:
                if attempt < ATTEMPTS - 1:
                    self._sleep(BACKOFF_S * 2 ** attempt)
        raise RepositoryUnavailableError("DATABASE_UNREACHABLE")

    @contextmanager
    def _closing(self) -> Iterator[psycopg.Connection]:
        conn = self._open()
        try:
            yield conn
        except psycopg.Error as exc:  # driver messages can quote row values: keep the class name only
            raise RepositoryUnavailableError(f"DATABASE_ERROR_{type(exc).__name__}") from None
        finally:
            conn.close()

    @contextmanager
    def session(self) -> Iterator[psycopg.Connection]:
        """System work as the login role, not limited to a tenant. Same shape as Database.session()."""
        with self._closing() as conn, conn.transaction():
            _limit(conn)
            yield conn

    @contextmanager
    def tenant(self, tenant_id: str) -> Iterator[psycopg.Connection]:
        """Operator work: one transaction that can see one tenant only."""
        check_tenant_id(tenant_id)  # before opening anything
        with self._closing() as conn, tenant_transaction(conn, tenant_id):
            _limit(conn)
            yield conn


def _limit(conn: psycopg.Connection) -> None:
    conn.execute("SELECT set_config('statement_timeout', %s, TRUE)", (str(STATEMENT_TIMEOUT_MS),))


def apply_control_schema(conns: NeonConnections) -> list[str]:
    """Apply the proposed control plane schema after core_os.db.apply_migrations. Safe to repeat."""
    applied = []
    for path in (SCHEMA_DIR / f"{name}.sql" for name in CONTROL_SCHEMA):
        with conns.session() as conn:
            conn.execute(path.read_text(encoding="utf-8"))
        applied.append(path.stem)
    return applied
