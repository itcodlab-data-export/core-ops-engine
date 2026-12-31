"""Append-only, hash-chained audit records for swap decisions. Zero PII, zero secrets.

Free text never enters the ledger: notes are kept only as a SHA-256 digest. Fields are checked
against strict patterns, so an email address, a key or a URL cannot be written by mistake.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime

ACTIONS = frozenset({"TICKET_QUEUED", "TICKET_APPROVED", "TICKET_REJECTED", "TICKET_EXPIRED"})
REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,63}$")
CODE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
GENESIS = "0" * 64


class LedgerError(ValueError):
    """A record was refused or the chain does not verify."""


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    ticket_id: str
    action: str
    actor_ref: str
    reason_code: str
    note_digest: str | None
    at: str
    prev_hash: str
    hash: str


def _digest(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLedger:
    def __init__(self) -> None:
        self._rows: list[AuditRecord] = []

    def append(self, ticket_id: str, action: str, actor_ref: str, reason_code: str, at: datetime,
               note: str | None = None) -> AuditRecord:
        if action not in ACTIONS:
            raise LedgerError("unknown action")
        for value in (ticket_id, actor_ref):
            if not isinstance(value, str) or not REF.match(value):
                raise LedgerError("references must be plain ids (no emails, URLs or spaces)")
        if not CODE.match(reason_code or ""):
            raise LedgerError("reason must be a machine code")
        if at.tzinfo is None:
            raise LedgerError("timestamps need a timezone")
        if self._rows and at.isoformat() < self._rows[-1].at:
            raise LedgerError("records must be appended in time order")
        prev = self._rows[-1].hash if self._rows else GENESIS
        row = {"seq": len(self._rows) + 1, "ticket_id": ticket_id, "action": action, "actor_ref": actor_ref,
               "reason_code": reason_code, "at": at.isoformat(), "prev_hash": prev,
               "note_digest": hashlib.sha256(note.encode()).hexdigest() if note else None}
        rec = AuditRecord(hash=_digest(row), **row)
        self._rows.append(rec)
        return rec

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._rows)

    def head(self) -> str:
        return self._rows[-1].hash if self._rows else GENESIS

    @staticmethod
    def verify(records: tuple[AuditRecord, ...] | list[AuditRecord]) -> bool:
        prev = GENESIS
        for n, rec in enumerate(records, 1):
            data = asdict(rec)
            if rec.seq != n or rec.prev_hash != prev or _digest(data) != rec.hash:
                return False
            prev = rec.hash
        return True
