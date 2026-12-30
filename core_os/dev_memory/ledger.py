"""Structured engineering events in dev_memory_events.

The table's own `kind` column allows only PR / CI / MERGE / NOTE, so the exact event type is kept in details_json.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime

from ..db import Database
from ..errors import CoreOSError
from ..heartbeat.scrubber import assert_clean

KINDS = {"PR_OPENED": "PR", "PR_MERGED": "MERGE", "AUDIT_PASSED": "NOTE", "DRILL_VERIFIED": "NOTE",
         "MIGRATION_APPLIED": "NOTE"}
REF = re.compile(r"[A-Za-z0-9#][A-Za-z0-9#._/-]{0,79}")
SHA = re.compile(r"[0-9a-f]{7,40}")


class LedgerError(CoreOSError):
    """The event or generated file breaks a ledger rule."""


@dataclass(frozen=True)
class Event:
    event_type: str
    ref: str  # "PR#8", "003_name", a backup id
    title: str
    recorded_at: datetime
    commit_sha: str | None = None


def check(event_type: str, ref: str, title: str, commit_sha: str | None) -> None:
    if event_type not in KINDS:
        raise LedgerError("unknown event type")
    if not REF.fullmatch(ref):
        raise LedgerError("bad ref")
    if not title.strip() or len(title) > 160 or not title.isprintable():
        raise LedgerError("title must be one line of 1 to 160 characters")
    if commit_sha is not None and not SHA.fullmatch(commit_sha):
        raise LedgerError("bad commit SHA")
    assert_clean(title)


def record(db: Database, event_type: str, ref: str, title: str, commit_sha: str | None = None) -> bool:
    """Store an event once per (type, ref). Returns False if it was already there."""
    check(event_type, ref, title, commit_sha)
    with db.session() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('dev_memory_events'))")
        done = conn.execute(
            "INSERT INTO dev_memory_events (kind, ref, commit_sha, status, details_json) "
            "SELECT %(kind)s, %(ref)s, %(sha)s, 'RECORDED', %(details)s::jsonb WHERE NOT EXISTS ("
            "SELECT 1 FROM dev_memory_events WHERE ref = %(ref)s AND details_json->>'event_type' = %(type)s)",
            {"kind": KINDS[event_type], "ref": ref, "sha": commit_sha, "type": event_type,
             "details": json.dumps({"event_type": event_type, "title": title})})
        return done.rowcount == 1


def events(db: Database) -> list[Event]:
    """Every structured event, oldest first. Rows written without an event type are left out."""
    with db.session() as conn:
        rows = conn.execute(
            "SELECT ref, commit_sha, recorded_at, details_json AS d FROM dev_memory_events "
            "WHERE details_json->>'event_type' = ANY(%s) ORDER BY event_id", (list(KINDS),)).fetchall()
    return [Event(r["d"]["event_type"], r["ref"], r["d"]["title"], r["recorded_at"], r["commit_sha"]) for r in rows]
