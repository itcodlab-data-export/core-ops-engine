"""Tenant context for one transaction.

Inside: the connection acts as core_os_control (no table ownership, no BYPASSRLS) and
app.current_tenant_id is set. Both are transaction-local, so commit or rollback removes them,
also behind a transaction-mode pooler. The reset is checked on exit; a connection that still
carries tenant state is closed instead of being handed to the next caller.
"""
from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row

from core_os.errors import CoreOSError

CONTROL_ROLE = "core_os_control"
_TENANT = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")


class MissingTenantContextError(CoreOSError):
    """No valid tenant: nothing is read or written."""


class TenantLeakError(CoreOSError):
    """Tenant state survived the transaction, or could not be established safely."""


def check_tenant_id(tenant_id: object) -> str:
    if not isinstance(tenant_id, str) or not _TENANT.fullmatch(tenant_id):
        raise MissingTenantContextError("a valid tenant_id is required")
    return tenant_id


def _state(conn: psycopg.Connection) -> dict:
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            "SELECT current_user::text AS who, session_user::text AS login, r.rolsuper OR r.rolbypassrls AS bypass, "
            "COALESCE(current_setting('app.current_tenant_id', TRUE), '') AS tenant "
            "FROM pg_roles r WHERE r.rolname = current_user").fetchone()


def _assert_reset(conn: psycopg.Connection) -> None:
    if conn.closed or conn.broken:
        return
    try:
        now = _state(conn)
        clean = now["tenant"] == "" and now["who"] == now["login"]
        if not conn.autocommit:
            conn.rollback()  # end the read above
    except psycopg.Error:
        clean = False
    if not clean:
        conn.close()
        raise TenantLeakError("tenant context survived its transaction; connection closed")


@contextmanager
def tenant_transaction(conn: psycopg.Connection, tenant_id: str) -> Iterator[psycopg.Connection]:
    """One transaction limited to one tenant. Refuses to start inside another transaction,
    because SET LOCAL would then outlive this block."""
    tenant = check_tenant_id(tenant_id)
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise TenantLeakError("tenant context needs an idle connection")
    try:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE core_os_control")
            # set_config(..., TRUE) is SET LOCAL with a bound parameter
            conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (tenant,))
            now = _state(conn)
            if now["who"] != CONTROL_ROLE or now["bypass"] or now["tenant"] != tenant:
                raise TenantLeakError("tenant context was not applied")
            yield conn
    finally:
        _assert_reset(conn)
