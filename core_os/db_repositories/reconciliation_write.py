"""Resolve an unknown send. The provider's sent check decides; the operator only confirms it."""
from __future__ import annotations

import hmac

from core_os import shield
from core_os.tenant_guard.admin_audit_chain import AuditActor
from core_os.upe import record_transition

from .audited_write import AuditedWrites, WriteResult
from .errors import ConflictError
from .reconciliation_read import find_dispatch, provider_check

NEEDS = {"CONFIRM": ("CONFIRMED", "SENT"), "SAFE_ABORT": ("ABORTED", "NOT_SENT")}


class ReconciliationWrites(AuditedWrites):
    def find_dispatch(self, job_id: str) -> dict:
        """Current state of one dispatched job plus the audit row of its resolution, if an operator made one."""
        with self._conns.tenant(self._tenant) as conn:
            job = find_dispatch(conn, job_id)
            action = {"CONFIRMED": "RECONCILE_CONFIRM", "ABORTED": "RECONCILE_SAFE_ABORT"}.get(job["state"])
            audit = self._find(conn, action, job["idempotency_key"]) if action else None
            return {"job_id": job["job_id"], "idempotency_key": job["idempotency_key"], "state": job["state"],
                    "resolution_audit": audit}

    def provider_check(self, job_id: str, idempotency_key: str) -> str:
        with self._conns.tenant(self._tenant) as conn:
            return provider_check(conn, job_id, idempotency_key)

    def resolve_reconciliation(self, job_id: str, action: str, idempotency_key: str, actor: AuditActor,
                               reason: str) -> WriteResult:
        self._allow(actor)
        if action not in NEEDS:
            raise ConflictError("ACTION_INVALID")
        state, evidence = NEEDS[action]
        with self._conns.tenant(self._tenant) as conn:
            job = find_dispatch(conn, job_id, lock=True)
            if not hmac.compare_digest(job["idempotency_key"].encode(), idempotency_key.encode()):
                raise ConflictError("IDEMPOTENCY_KEY_MISMATCH")
            if job["state"] == state:
                audit = self._replay(conn, actor, f"RECONCILE_{action}", job_id, reason, idempotency_key)
                return WriteResult(audit, True, {"state": state})
            if job["state"] in ("CONFIRMED", "ABORTED"):
                raise ConflictError("ALREADY_RESOLVED")
            if job["state"] != "RECONCILIATION_REQUIRED":
                raise ConflictError("NOT_RECONCILABLE")
            check = provider_check(conn, job_id, idempotency_key)
            if check != evidence:
                raise ConflictError("PROVIDER_CHECK_REQUIRED" if check == "UNKNOWN" else "PROVIDER_CHECK_DISAGREES")
            token = int(job["fencing_token"])
            changed = conn.execute(
                "UPDATE mbc_jobs SET state = %s, fencing_token = fencing_token + 1, updated_at = now() "
                "WHERE job_id = %s AND state = 'RECONCILIATION_REQUIRED' AND fencing_token = %s",
                (state, job_id, token)).rowcount
            if changed != 1:
                raise ConflictError("STALE_RESOLUTION")
            # same follow-up as core_os.inbound does for a provider sent-check event
            record_transition(conn, job_id, idempotency_key, "RECONCILIATION_REQUIRED", state, token + 1,
                              f"operator {action}")
            conn.execute("UPDATE idempotency_keys SET state = %s, updated_at = now() WHERE idempotency_key = %s",
                         (state, idempotency_key))
            shield.close_attempt(conn, job_id)
            if state == "CONFIRMED":
                shield.record_feedback(conn, "DELIVERED", job_id=job_id)
            audit = self._audit(conn, actor, f"RECONCILE_{action}", job_id, reason, idempotency_key,
                                {"state": state, "provider_check": check, "fencing_token": token + 1})
            return WriteResult(audit, False, {"state": state})
