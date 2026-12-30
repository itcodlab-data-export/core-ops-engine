"""CORE-020 Part B, DEV M: structured PR / CI audit ledger writer (dev_memory_events).

One short transaction per row (Claim-All-Then-Close). Rows are validated before they are
written: the kind must be one the schema allows, a commit SHA must be 7..40 lower-case hex,
and details are scrubbed: secret-looking keys become [REDACTED], every string is passed
through the secret broker's redactor, and nested data is capped in size.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from ..db import Database
from ..secret_broker import redact
from .errors import DevMemoryError

KINDS = frozenset({"PR", "CI", "MERGE", "NOTE"})
STATUSES = frozenset({"OPENED", "UPDATED", "READY", "PASSED", "FAILED", "MERGED", "CLOSED", "INFO"})
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_REF = re.compile(r"^[A-Za-z0-9_.#/\-]{1,120}$")
_SECRET_KEY = re.compile(r"(?i)token|secret|password|passwd|seed|totp|dsn|cookie|credential|api_?key|private")
MAX_DETAILS_BYTES = 8 * 1024


@dataclass(frozen=True)
class DevEvent:
    event_id: int
    kind: str
    ref: str
    commit_sha: str | None
    status: str
    details: Mapping[str, Any]
    recorded_at: datetime


def scrub(value: Any, depth: int = 0) -> Any:
    """Recursively drop secret-looking keys and redact secret-looking strings."""
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        return {str(k)[:64]: ("[REDACTED]" if _SECRET_KEY.search(str(k)) else scrub(v, depth + 1))
                for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [scrub(v, depth + 1) for v in list(value)[:50]]
    if isinstance(value, str):
        return redact(value)[:500]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact(str(value))[:500]


class DevMemoryLedger:
    def __init__(self, db: Database) -> None:
        self._db = db

    def record(self, kind: str, ref: str, status: str, *, commit_sha: str | None = None,
               details: Mapping[str, Any] | None = None) -> int:
        if kind not in KINDS:
            raise DevMemoryError("kind not allowed")
        if status not in STATUSES:
            raise DevMemoryError("status not allowed")
        if not _REF.match(ref or ""):
            raise DevMemoryError("ref must be 1..120 safe characters")
        if commit_sha is not None and not _SHA.match(commit_sha):
            raise DevMemoryError("commit_sha must be 7..40 lower-case hex")
        body = json.dumps(scrub(dict(details or {})), sort_keys=True)
        if len(body.encode()) > MAX_DETAILS_BYTES:
            raise DevMemoryError("details too large")
        with self._db.session() as conn:
            row = conn.execute(
                "INSERT INTO dev_memory_events (kind, ref, commit_sha, status, details_json) "
                "VALUES (%s, %s, %s, %s, %s::jsonb) RETURNING event_id",
                (kind, ref, commit_sha, status, body)).fetchone()
        return int(row["event_id"])

    def recent(self, limit: int = 20, ref: str | None = None) -> list[DevEvent]:
        limit = max(1, min(int(limit), 200))
        sql = ("SELECT event_id, kind, ref, commit_sha, status, details_json, recorded_at "
               "FROM dev_memory_events {} ORDER BY event_id DESC LIMIT %s")
        with self._db.session() as conn:
            if ref is None:
                rows = conn.execute(sql.format(""), (limit,)).fetchall()
            else:
                rows = conn.execute(sql.format("WHERE ref = %s"), (ref, limit)).fetchall()
        return [DevEvent(r["event_id"], r["kind"], r["ref"], r["commit_sha"], r["status"],
                         r["details_json"], r["recorded_at"]) for r in rows]
