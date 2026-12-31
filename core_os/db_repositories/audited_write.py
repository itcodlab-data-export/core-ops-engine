"""Shared base of the write repositories: tenant, actor and the audit replay rule."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

import psycopg

from core_os.tenant_guard.admin_audit_chain import AuditActor, AuditRejected, AuditRow, append_audit, find_audit
from core_os.tenant_guard.rls_context import check_tenant_id

from .connection_pool import NeonConnections
from .errors import ConflictError

WRITER_ROLES = frozenset({"ADMIN", "OPERATOR"})


@dataclass(frozen=True)
class WriteResult:
    """audit is None only when an inbound event, not an operator, had already settled the job."""
    audit: AuditRow | None
    replayed: bool = False
    data: Mapping[str, Any] | None = None


class AuditedWrites:
    def __init__(self, conns: NeonConnections, tenant_id: str) -> None:
        self._conns, self._tenant = conns, check_tenant_id(tenant_id)

    @staticmethod
    def _allow(actor: AuditActor, roles: frozenset[str] = WRITER_ROLES) -> None:
        if actor.role not in roles:
            raise ConflictError("ROLE_NOT_ALLOWED")

    def _audit(self, conn: psycopg.Connection, actor: AuditActor, action: str, target: str, reason: str, key: str,
               payload: Mapping[str, Any]) -> AuditRow:
        """Last statement of every write, in the same transaction as the change."""
        try:
            return append_audit(conn, self._tenant, actor, action=action, target_id=target, reason=reason,
                                idempotency_key=key, payload=payload)
        except AuditRejected as exc:
            raise ConflictError(str(exc)) from None

    def _find(self, conn: psycopg.Connection, action: str, key: str) -> AuditRow | None:
        return find_audit(conn, self._tenant, action, key)

    def _replay(self, conn: psycopg.Connection, actor: AuditActor, action: str, target: str, reason: str,
                key: str) -> AuditRow | None:
        """The same request again gets its first audit row. The same key for something else is a conflict."""
        row = self._find(conn, action, key)
        if row is not None and (row.actor_role, row.target_id, row.reason) != (actor.role, target, reason):
            raise ConflictError("ALREADY_RECORDED_DIFFERENTLY")
        return row
