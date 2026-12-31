"""Tamper detector for the admin audit chain. Reads in batches; stops at the first broken row."""
from __future__ import annotations

import psycopg
from psycopg.rows import class_row, dict_row

from .admin_audit_chain import GENESIS, AuditRow, ChainReport

BATCH = 500


def verify_chain(conn: psycopg.Connection, tenant_id: str, *, expected_head: str | None = None) -> ChainReport:
    """Run inside a tenant transaction. Any edited, inserted, reordered or missing row fails."""
    prev, seq = GENESIS, 0
    # the head first: rows committed after this read are newer than the head and are ignored below
    with conn.cursor(row_factory=dict_row) as cur:
        head = cur.execute("SELECT last_seq, last_hash FROM admin_audit_heads WHERE tenant_id = %s",
                           (tenant_id,)).fetchone()
        rows = cur.execute("SELECT count(*) AS n FROM admin_audit_log WHERE tenant_id = %s", (tenant_id,)).fetchone()
    if head is None:
        broken = rows["n"] > 0 or expected_head not in (None, GENESIS)
        return ChainReport(not broken, 0, None, "HEAD_MISSING" if broken else None)
    last = head["last_seq"]
    while seq < last:
        with conn.cursor(row_factory=class_row(AuditRow)) as cur:
            batch = cur.execute(
                "SELECT tenant_id, seq, actor_role, actor_token_sha256_prefix, action, target_id, reason, "
                "idempotency_key, payload_hash, prev_hash, entry_hash, created_at_utc FROM admin_audit_log "
                "WHERE tenant_id = %s AND seq > %s AND seq <= %s ORDER BY seq LIMIT %s",
                (tenant_id, seq, last, BATCH)).fetchall()
        if not batch:
            return ChainReport(False, seq, seq + 1, "ROW_MISSING", prev)
        for row in batch:
            problem = ("ROW_MISSING" if row.seq != seq + 1 else "LINK_BROKEN" if row.prev_hash != prev
                       else "ROW_CHANGED" if row.entry_hash != row.expected_hash() else None)
            if problem:
                return ChainReport(False, seq, seq + 1, problem, prev)
            prev, seq = row.entry_hash, row.seq
    if prev != head["last_hash"]:
        return ChainReport(False, seq, last, "HEAD_MISMATCH", prev)
    if expected_head is not None and prev != expected_head:
        return ChainReport(False, seq, last, "HEAD_NOT_EXPECTED", prev)
    return ChainReport(True, seq, head=prev)
