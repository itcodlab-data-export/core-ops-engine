"""Human approval tickets, stored. Same rules as the CORE-019 gate: 15 min ticket, 10 min one-time
token kept only as a digest, and abort or expiry always frees the action's locks."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from typing import Any

import psycopg

from core_os.tenant_guard.admin_audit_chain import AuditActor

from .audited_write import AuditedWrites, WriteResult
from .errors import ConflictError, ExpiredError, NotFoundError, RefusedError
from .lock_release import release_action

TOKEN_TTL_S = 600
ACTIONS = ("REQUEST_TOKEN", "APPROVE", "ABORT_RELEASE_LOCKS")


def _digest(ticket_id: str, token: str) -> str:
    return hashlib.sha256(f"{ticket_id}|{token}".encode()).hexdigest()


class ApprovalWrites(AuditedWrites):
    def record_approval_action(self, ticket_id: str, action: str, actor: AuditActor, reason: str, *,
                               review_token: str | None = None) -> WriteResult:
        self._allow(actor)
        if action not in ACTIONS:
            raise ConflictError("ACTION_INVALID")
        with self._conns.tenant(self._tenant) as conn:
            ticket = conn.execute("SELECT *, deadline <= now() AS late, token_expires_at <= now() AS token_late "
                                  "FROM control_approval_tickets WHERE ticket_id = %s FOR UPDATE",
                                  (ticket_id,)).fetchone()
            if ticket is None:
                raise NotFoundError("TICKET_NOT_FOUND")
            live = ticket["state"] in ("OPEN", "IN_REVIEW")
            expired = ticket["state"] == "EXPIRED_AUTO_ABORT" or (live and ticket["late"])
            if expired and live:
                _close(conn, ticket_id, "EXPIRED_AUTO_ABORT", None)
                release_action(conn, ticket["subject_ref"])
            if not expired:
                return self._act(conn, ticket, action, actor, reason, review_token)
        raise ExpiredError("TICKET_EXPIRED")  # after the commit, so the expiry and lock release stay

    def _act(self, conn: psycopg.Connection, ticket: dict[str, Any], action: str, actor: AuditActor, reason: str,
             token: str | None) -> WriteResult:
        ticket_id, state = ticket["ticket_id"], ticket["state"]
        if action == "REQUEST_TOKEN":
            if state not in ("OPEN", "IN_REVIEW"):
                raise ConflictError(f"ALREADY_{state}")
            fresh = secrets.token_urlsafe(32)  # returned once, never stored; an older token stops working
            conn.execute("UPDATE control_approval_tickets SET state = 'IN_REVIEW', reviewer = %s, token_digest = %s, "
                         "token_expires_at = now() + make_interval(secs => %s) WHERE ticket_id = %s",
                         (f"control:{actor.role.lower()}", _digest(ticket_id, fresh), TOKEN_TTL_S, ticket_id))
            audit = self._audit(conn, actor, "APPROVAL_REQUEST_TOKEN", ticket_id, reason, str(uuid.uuid4()),
                                {"from": state, "to": "IN_REVIEW"})
            return WriteResult(audit, False, {"state": "IN_REVIEW", "review_token": fresh, "locks_released": None})
        done = "APPROVED" if action == "APPROVE" else "ABORTED"
        if state == done:
            audit = self._replay(conn, actor, f"APPROVAL_{action}", ticket_id, reason, ticket_id)
            freed = release_action(conn, ticket["subject_ref"]) if done == "ABORTED" else None
            return WriteResult(audit, True, {"state": done, "review_token": None, "locks_released": freed})
        if state not in ("OPEN", "IN_REVIEW"):
            raise ConflictError(f"ALREADY_{state}")
        freed = None
        if action == "APPROVE":
            _check_token(ticket, token)
            _close(conn, ticket_id, done, f"control:{actor.role.lower()}")
        else:
            _close(conn, ticket_id, done, f"control:{actor.role.lower()}")
            freed = release_action(conn, ticket["subject_ref"])
        audit = self._audit(conn, actor, f"APPROVAL_{action}", ticket_id, reason, ticket_id,
                            {"from": state, "to": done, "locks_released": freed})
        return WriteResult(audit, False, {"state": done, "review_token": None, "locks_released": freed})


def _check_token(ticket: dict[str, Any], token: str | None) -> None:
    if ticket["state"] != "IN_REVIEW" or ticket["token_digest"] is None:
        raise ConflictError("REVIEW_NOT_STARTED")
    if ticket["token_late"]:
        raise ExpiredError("REVIEW_TOKEN_EXPIRED")
    if not hmac.compare_digest(ticket["token_digest"], _digest(ticket["ticket_id"], token or "")):
        raise RefusedError("REVIEW_TOKEN_INVALID")


def _close(conn: psycopg.Connection, ticket_id: str, state: str, reviewer: str | None) -> None:
    conn.execute("UPDATE control_approval_tickets SET state = %s, reviewer = COALESCE(%s, reviewer), "
                 "token_digest = NULL, token_expires_at = NULL, closed_at = now() WHERE ticket_id = %s", (state, reviewer, ticket_id))
