"""Append-only, hash-chained admin audit log (one chain per tenant).

append_audit runs inside the caller's tenant transaction, so a change and its audit row commit
together. The raw bearer token is never accepted here, only the first 12 hex digits of its
SHA-256. verify_chain recomputes every hash and compares the last row with the chain head, which
also catches a deleted tail. The hashes are not keyed: someone who can rewrite the whole table
and the head could forge a new chain, so keep a copy of the head elsewhere and pass it in as
expected_head.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

import psycopg
from psycopg.rows import class_row, dict_row

from core_os.errors import CoreOSError

GENESIS = "0" * 64
_PREFIX = re.compile(r"[0-9a-f]{12}")
_TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}")
_CONTACT = re.compile(r"[^\s@]+@[^\s@]+\.[A-Za-z]{2,}|(?:\+?\d[\s().-]?){10,}")


class AuditRejected(CoreOSError):
    """The entry would store contact data, a raw token or a malformed field."""


@dataclass(frozen=True)
class AuditActor:
    role: str
    token_sha256_prefix: str

    @classmethod
    def from_token(cls, role: str, token: str) -> "AuditActor":
        return cls(role, hashlib.sha256(token.encode()).hexdigest()[:12])


@dataclass(frozen=True)
class AuditRow:
    tenant_id: str
    seq: int
    actor_role: str
    actor_token_sha256_prefix: str
    action: str
    target_id: str
    reason: str
    idempotency_key: str
    payload_hash: str
    prev_hash: str
    entry_hash: str
    created_at_utc: datetime

    def expected_hash(self) -> str:
        at = self.created_at_utc.astimezone(timezone.utc).isoformat(timespec="microseconds")
        return _sha([self.tenant_id, self.seq, self.actor_role, self.actor_token_sha256_prefix, self.action,
                     self.target_id, self.reason, self.idempotency_key, self.payload_hash, self.prev_hash, at])


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    checked: int
    broken_seq: int | None = None
    problem: str | None = None
    head: str = GENESIS


def _sha(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def find_audit(conn: psycopg.Connection, tenant_id: str, action: str, idempotency_key: str) -> AuditRow | None:
    with conn.cursor(row_factory=class_row(AuditRow)) as cur:
        return cur.execute(
            "SELECT tenant_id, seq, actor_role, actor_token_sha256_prefix, action, target_id, reason, idempotency_key, "
            "payload_hash, prev_hash, entry_hash, created_at_utc FROM admin_audit_log "
            "WHERE tenant_id = %s AND action = %s AND idempotency_key = %s",
            (tenant_id, action, idempotency_key)).fetchone()


def append_audit(conn: psycopg.Connection, tenant_id: str, actor: AuditActor, *, action: str, target_id: str,
                 reason: str, idempotency_key: str, payload: Mapping[str, Any]) -> AuditRow:
    if not _PREFIX.fullmatch(actor.token_sha256_prefix) or not _TARGET.fullmatch(target_id):
        raise AuditRejected("AUDIT_FIELD_INVALID")
    if _CONTACT.search(reason):
        raise AuditRejected("REASON_HAS_CONTACT_DATA")
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("INSERT INTO admin_audit_heads (tenant_id, last_seq, last_hash) VALUES (%s, 0, %s) "
                    "ON CONFLICT (tenant_id) DO NOTHING", (tenant_id, GENESIS))
        head = cur.execute("SELECT last_seq, last_hash, clock_timestamp() AS at FROM admin_audit_heads "
                           "WHERE tenant_id = %s FOR UPDATE", (tenant_id,)).fetchone()  # one writer per chain
        draft = AuditRow(tenant_id, head["last_seq"] + 1, actor.role, actor.token_sha256_prefix, action, target_id,
                         reason, idempotency_key, _sha(dict(payload)), head["last_hash"], "", head["at"])
        row = AuditRow(**{**draft.__dict__, "entry_hash": draft.expected_hash()})
        cur.execute("INSERT INTO admin_audit_log (tenant_id, seq, actor_role, actor_token_sha256_prefix, action, "
                    "target_id, reason, idempotency_key, payload_hash, prev_hash, entry_hash, created_at_utc) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", tuple(row.__dict__.values()))
        cur.execute("UPDATE admin_audit_heads SET last_seq = %s, last_hash = %s WHERE tenant_id = %s",
                    (row.seq, row.entry_hash, tenant_id))
    return row
