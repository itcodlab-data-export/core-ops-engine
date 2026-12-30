"""Audit rows for control plane writes, saved in the same transaction as the change.

There is no dedicated table yet, so rows go to branch_memories under a reserved branch name. They are
insert-only here and covered by the AMB backup, but no trigger protects them: a migration with an
append-only table should replace this class.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Protocol

import psycopg

RESERVED_BRANCH = "_control_plane"


@dataclass(frozen=True)
class Intent:
    action: str
    target: str
    actor: str
    role: str
    reason: str


@dataclass(frozen=True)
class AuditRow(Intent):
    audit_id: str
    recorded_at: datetime


class AuditStore(Protocol):
    def record(self, conn: psycopg.Connection, intent: Intent) -> AuditRow: ...
    def find(self, conn: psycopg.Connection, target: str, actions: tuple[str, ...]) -> AuditRow | None: ...


class BranchMemoryAudit:
    def record(self, conn: psycopg.Connection, intent: Intent) -> AuditRow:
        audit_id = f"audit_{uuid.uuid4().hex}"
        row = conn.execute("INSERT INTO branch_memories (branch, mem_key, value_json) VALUES (%s,%s,%s) "
                           "RETURNING updated_at", (RESERVED_BRANCH, audit_id, json.dumps(asdict(intent)))).fetchone()
        return AuditRow(**asdict(intent), audit_id=audit_id, recorded_at=row["updated_at"])

    def find(self, conn: psycopg.Connection, target: str, actions: tuple[str, ...]) -> AuditRow | None:
        row = conn.execute("SELECT mem_key, value_json, updated_at FROM branch_memories WHERE branch = %s "
                           "AND value_json->>'target' = %s AND value_json->>'action' = ANY(%s) "
                           "ORDER BY memory_id DESC LIMIT 1", (RESERVED_BRANCH, target, list(actions))).fetchone()
        return AuditRow(**row["value_json"], audit_id=row["mem_key"], recorded_at=row["updated_at"]) if row else None
