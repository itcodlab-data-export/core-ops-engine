"""Write side: kill switch, channel pause and onboarding. Each call is one atomic transaction.

ControlWriteRepo also carries the reconciliation and approval writes from their own modules.
"""
from __future__ import annotations

import uuid
from typing import Callable

from core_os import outbox
from core_os.tenant_guard.admin_audit_chain import AuditActor

from .approval_write import ApprovalWrites
from .audited_write import WriteResult
from .errors import ConflictError, NotFoundError
from .reconciliation_write import ReconciliationWrites

ADMIN_ONLY = frozenset({"ADMIN"})


class ControlWriteRepo(ReconciliationWrites, ApprovalWrites):
    def toggle_kill_switch(self, engaged: bool, actor: AuditActor, reason: str, *, idempotency_key: str | None = None,
                           sync_push: Callable[[], bool] | None = None) -> WriteResult:
        """State + outbox event + audit row commit together; then the EAC push runs, outside the
        transaction. A failed push loses nothing: the event waits in the outbox (data['pushed'] = False)."""
        self._allow(actor, ADMIN_ONLY)
        if not isinstance(engaged, bool):
            raise ConflictError("KILL_SWITCH_STATE_INVALID")
        action, key = "KILL_SWITCH_ON" if engaged else "KILL_SWITCH_OFF", idempotency_key or str(uuid.uuid4())
        with self._conns.tenant(self._tenant) as conn:
            conn.execute("LOCK TABLE control_kill_switch IN SHARE ROW EXCLUSIVE MODE")  # also covers the first set
            audit = self._replay(conn, actor, action, "global", reason, key)
            replayed = audit is not None
            if audit is None:
                conn.execute("INSERT INTO control_kill_switch (id, engaged) VALUES (1, %s) ON CONFLICT (id) DO UPDATE "
                             "SET engaged = EXCLUDED.engaged, version = control_kill_switch.version + 1, "
                             "changed_at = now()", (engaged,))
                outbox.emit(conn, "eac.kill_switch", {"on": engaged})
                audit = self._audit(conn, actor, action, "global", reason, key, {"engaged": engaged})
        return WriteResult(audit, replayed, {"engaged": engaged, "pushed": _push(sync_push)})

    def pause_or_resume_channel(self, channel: str, paused: bool, actor: AuditActor, reason: str, *,
                                idempotency_key: str | None = None) -> WriteResult:
        """While paused, a trigger on mbc_jobs refuses AUTHORIZED and DISPATCHING for this channel."""
        self._allow(actor)
        action, key = "CHANNEL_PAUSE" if paused else "CHANNEL_RESUME", idempotency_key or str(uuid.uuid4())
        with self._conns.tenant(self._tenant) as conn:
            if conn.execute("SELECT 1 FROM account_pools WHERE platform = %s LIMIT 1", (channel,)).fetchone() is None:
                raise NotFoundError("CHANNEL_NOT_FOUND")
            conn.execute("INSERT INTO control_channel_state (tenant_id, channel, paused, reason) VALUES "
                         "(%s,%s,FALSE,'') ON CONFLICT (tenant_id, channel) DO NOTHING", (self._tenant, channel))
            state = conn.execute("SELECT paused FROM control_channel_state WHERE channel = %s FOR UPDATE",
                                 (channel,)).fetchone()
            audit = self._replay(conn, actor, action, channel, reason, key)
            if audit is not None:
                return WriteResult(audit, True, {"paused": paused})
            conn.execute("UPDATE control_channel_state SET paused = %s, reason = %s, version = version + 1, "
                         "since = CASE WHEN paused = %s THEN since ELSE now() END WHERE channel = %s",
                         (paused, reason, paused, channel))
            audit = self._audit(conn, actor, action, channel, reason, key,
                                {"channel": channel, "paused": paused, "was_paused": state["paused"]})
            return WriteResult(audit, False, {"paused": paused})

    def record_onboarding_request(self, channel: str, account_ref: str, actor: AuditActor, reason: str) -> WriteResult:
        """One open request per channel and account: asking again returns the first one."""
        self._allow(actor)
        with self._conns.tenant(self._tenant) as conn:
            onboarding_id = f"onb_{uuid.uuid4().hex}"
            row = conn.execute(
                "INSERT INTO control_onboarding_requests (onboarding_id, tenant_id, channel, account_ref) "
                "VALUES (%s,%s,%s,%s) ON CONFLICT (tenant_id, channel, account_ref) "
                "WHERE status IN ('PENDING_OWNER_AUTH','IN_PROGRESS') DO NOTHING RETURNING onboarding_id, status",
                (onboarding_id, self._tenant, channel, account_ref)).fetchone()
            if row is not None:
                audit = self._audit(conn, actor, "ONBOARDING_START", account_ref, reason, onboarding_id,
                                    {"channel": channel, "account_ref": account_ref})
                return WriteResult(audit, False, row)
            row = conn.execute("SELECT onboarding_id, status FROM control_onboarding_requests WHERE channel = %s "
                               "AND account_ref = %s AND status IN ('PENDING_OWNER_AUTH','IN_PROGRESS')",
                               (channel, account_ref)).fetchone()
            if row is None:  # it was closed between the two statements
                raise ConflictError("ONBOARDING_CHANGED")
            return WriteResult(self._find(conn, "ONBOARDING_START", row["onboarding_id"]), True, row)


def _push(sync_push: Callable[[], bool] | None) -> bool:
    if sync_push is None:
        return False
    try:
        return sync_push() is True
    except Exception:  # noqa: BLE001 - the change is stored; the outbox run retries the push
        return False
