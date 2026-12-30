"""Settle an unknown send, only the way the provider's own sent check answered.

CONFIRM needs SENT, SAFE_ABORT needs NOT_SENT. Anything else is refused and nothing is written.
The write is the one the inbound return loop makes (core_os/inbound/return_loop.py), plus the operator's audit row.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Callable

import psycopg

from .. import shield
from ..db import Database
from ..upe import record_transition
from .audit_store import AuditRow, AuditStore, Intent
from .errors import Conflict, NotFound
from .ports import read_port

OUTCOME = {"CONFIRM": ("CONFIRMED", "SENT"), "SAFE_ABORT": ("ABORTED", "NOT_SENT")}
AUDIT_ACTIONS = ("RECONCILE_CONFIRM", "RECONCILE_SAFE_ABORT")
ProviderCheck = Callable[[str, str], str]


@dataclass(frozen=True)
class DispatchState:
    job_id: str
    idempotency_key: str
    state: str
    audit: AuditRow | None


def provider_check(port: ProviderCheck | None, job_id: str, key: str) -> str:
    """No port, a failing port or an odd answer all mean UNKNOWN."""
    reading = read_port(port, job_id, key)
    return reading.value if reading.connected and reading.value in ("SENT", "NOT_SENT") else "UNKNOWN"


def find(db: Database, store: AuditStore, job_id: str) -> DispatchState:
    with db.session() as conn:
        row = conn.execute("SELECT j.state, k.idempotency_key FROM mbc_jobs j JOIN idempotency_keys k "
                           "ON k.job_id = j.job_id WHERE j.job_id = %s", (job_id,)).fetchone()
        if row is None:
            raise NotFound("JOB_NOT_FOUND")
        audit = store.find(conn, job_id, AUDIT_ACTIONS) if row["state"] in ("CONFIRMED", "ABORTED") else None
    return DispatchState(job_id, row["idempotency_key"], row["state"], audit)


def settle(db: Database, store: AuditStore, job_id: str, key: str, new: str, intent: Intent) -> AuditRow:
    """Fenced RECONCILIATION_REQUIRED -> CONFIRMED | ABORTED. The caller has checked the provider."""
    with db.session() as conn:
        row = conn.execute("SELECT state, fencing_token FROM mbc_jobs WHERE job_id = %s FOR UPDATE",
                           (job_id,)).fetchone()
        if row is None:
            raise NotFound("JOB_NOT_FOUND")
        if row["state"] != "RECONCILIATION_REQUIRED":
            raise Conflict("ALREADY_RESOLVED" if row["state"] in ("CONFIRMED", "ABORTED") else "NOT_RECONCILABLE")
        _write(conn, job_id, key, new, int(row["fencing_token"]))
        return store.record(conn, intent)


def _write(conn: psycopg.Connection, job_id: str, key: str, new: str, token: int) -> None:
    done = conn.execute("UPDATE mbc_jobs SET state = %s, fencing_token = fencing_token + 1, updated_at = now() "
                        "WHERE job_id = %s AND fencing_token = %s", (new, job_id, token)).rowcount
    keyed = conn.execute("UPDATE idempotency_keys SET state = %s, updated_at = now() WHERE idempotency_key = %s "
                         "AND job_id = %s", (new, key, job_id)).rowcount
    if (done, keyed) != (1, 1):
        raise Conflict("JOB_CHANGED")
    record_transition(conn, job_id, key, "RECONCILIATION_REQUIRED", new, token + 1, "operator, provider check agreed")
    shield.close_attempt(conn, job_id)
    if new == "CONFIRMED":
        shield.record_feedback(conn, "DELIVERED", job_id=job_id)


@dataclass(frozen=True)
class Resolution:
    job_id: str
    idempotency_key: str
    state: str
    replayed: bool
    audit: AuditRow | None


def resolve(db: Database, store: AuditStore, port: ProviderCheck | None, job_id: str, key: str, action: str,
            intent: Intent) -> Resolution:
    """The whole guard: right key, right state, provider agrees, then one fenced write."""
    new, evidence = OUTCOME[action]
    record = find(db, store, job_id)
    if not hmac.compare_digest(record.idempotency_key.encode(), key.encode()):
        raise Conflict("IDEMPOTENCY_KEY_MISMATCH")
    if record.state == new:
        return Resolution(job_id, key, new, True, record.audit)
    if record.state in ("CONFIRMED", "ABORTED"):
        raise Conflict("ALREADY_RESOLVED")
    if record.state != "RECONCILIATION_REQUIRED":
        raise Conflict("NOT_RECONCILABLE")
    check = provider_check(port, job_id, key)
    if check != evidence:
        raise Conflict("PROVIDER_CHECK_REQUIRED" if check == "UNKNOWN" else "PROVIDER_CHECK_DISAGREES")
    return Resolution(job_id, key, new, False, settle(db, store, job_id, key, new, intent))
