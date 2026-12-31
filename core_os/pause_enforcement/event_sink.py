"""Audit events of the pause guard. The same decision about the same attempt always has the same id."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Protocol

from ..db import Database

RESERVED_BRANCH = "_pause_guard"


@dataclass(frozen=True)
class GuardEvent:
    job_id: str
    fencing_token: int
    stage: str          # AUTHORIZE | DISPATCH
    allowed: bool
    code: str
    state_version: str

    @property
    def event_id(self) -> str:
        parts = json.dumps([self.job_id, self.fencing_token, self.stage, self.allowed, self.code, self.state_version])
        return "pg_" + hashlib.sha256(parts.encode()).hexdigest()[:32]


class EventSink(Protocol):
    def write(self, event: GuardEvent) -> None:
        """Store the event durably or raise. Writing the same event twice keeps one row."""


class SqlEventSink:
    """Rows go to branch_memories under a reserved name: an existing table, unique per event id, in the AMB backup."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def write(self, event: GuardEvent) -> None:
        with self._db.session() as conn:
            conn.execute("INSERT INTO branch_memories (branch, mem_key, value_json) VALUES (%s,%s,%s) "
                         "ON CONFLICT (branch, mem_key) DO NOTHING",
                         (RESERVED_BRANCH, event.event_id, json.dumps(asdict(event))))
