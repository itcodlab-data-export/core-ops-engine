"""What system jobs store for the control plane: branch ownership, measurements, provider answers
and new approval tickets. Runs as the login role. The control role has no write access to any of
these tables, so an operator session cannot make up evidence."""
from __future__ import annotations

import json
import uuid
from typing import Any, Mapping

from core_os.tenant_guard.rls_context import check_tenant_id

from .connection_pool import NeonConnections
from .control_read_repo import ADAPTERS
from .errors import ConflictError

TICKET_TTL_S = 900
READING_FIELDS = {"NEON": {"used_cu_hours", "budget_cu_hours"}, "EAC": {"watermark_lag_ms", "daily_quota_percent"},
                  "GATEWAY": {"state", "reason"}, "KV": {"status"}}


class ControlSystemRepo:
    def __init__(self, conns: NeonConnections) -> None:
        self._conns = conns

    def assign_branch(self, branch: str, tenant_id: str) -> None:
        """A branch belongs to one tenant for good; moving it would hand over its history."""
        with self._conns.session() as conn:
            conn.execute("INSERT INTO tenant_branches (branch, tenant_id) VALUES (%s,%s) "
                         "ON CONFLICT (branch) DO NOTHING",
                         (branch, check_tenant_id(tenant_id)))
            row = conn.execute("SELECT tenant_id FROM tenant_branches WHERE branch = %s", (branch,)).fetchone()
            if row["tenant_id"] != tenant_id:
                raise ConflictError("BRANCH_OWNED_BY_ANOTHER_TENANT")

    def record_reading(self, reading: str, value: Mapping[str, Any]) -> None:
        if reading not in READING_FIELDS or not set(value) <= READING_FIELDS[reading]:
            raise ConflictError("READING_INVALID")
        with self._conns.session() as conn:
            conn.execute("INSERT INTO control_system_readings (reading, value_json) VALUES (%s,%s) "
                         "ON CONFLICT (reading) DO UPDATE SET value_json = EXCLUDED.value_json, observed_at = now()",
                         (reading, json.dumps(dict(value))))

    def record_adapter_health(self, adapter: str, status: str) -> None:
        if adapter not in ADAPTERS:
            raise ConflictError("ADAPTER_UNKNOWN")
        with self._conns.session() as conn:
            conn.execute("INSERT INTO control_adapter_health (adapter, status) VALUES (%s,%s) ON CONFLICT (adapter) "
                         "DO UPDATE SET status = EXCLUDED.status, checked_at = now()", (adapter, status))

    def record_deliverability(self, tenant_id: str, check_id: str, name: str, passed: bool) -> None:
        with self._conns.session() as conn:
            conn.execute("INSERT INTO control_deliverability_results (tenant_id, check_id, name, status) "
                         "VALUES (%s,%s,%s,%s) ON CONFLICT (tenant_id, check_id) DO UPDATE SET name = EXCLUDED.name, "
                         "status = EXCLUDED.status, checked_at = now()",
                         (check_tenant_id(tenant_id), check_id, name, "PASS" if passed is True else "FAIL"))

    def record_backup_run(self, system: str, kind: str, status: str) -> None:
        with self._conns.session() as conn:
            conn.execute("INSERT INTO control_backup_runs (system, kind, status) VALUES (%s,%s,%s)",
                         (system, kind, status))

    def record_provider_check(self, job_id: str, idempotency_key: str, result: str) -> None:
        with self._conns.session() as conn:
            conn.execute("INSERT INTO control_provider_checks (job_id, idempotency_key, result) VALUES (%s,%s,%s)",
                         (job_id, idempotency_key, result))

    def open_ticket(self, tenant_id: str, trigger: str, subject_ref: str, action_key: str) -> str:
        """The same action while its ticket is live returns the same ticket."""
        tenant = check_tenant_id(tenant_id)
        with self._conns.session() as conn:
            conn.execute(
                "INSERT INTO control_approval_tickets (ticket_id, tenant_id, trigger_name, subject_ref, action_key, "
                "deadline) VALUES (%s,%s,%s,%s,%s, now() + make_interval(secs => %s)) ON CONFLICT (tenant_id, action_key) "
                "WHERE state IN ('OPEN','IN_REVIEW') DO NOTHING",
                (f"hitl_{uuid.uuid4().hex}", tenant, trigger, subject_ref, action_key, TICKET_TTL_S))
            return conn.execute("SELECT ticket_id FROM control_approval_tickets WHERE tenant_id = %s "
                                "AND action_key = %s AND state IN ('OPEN','IN_REVIEW')", (tenant, action_key)).fetchone()["ticket_id"]
