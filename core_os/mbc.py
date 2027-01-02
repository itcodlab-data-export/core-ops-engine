"""MBC: DB-backed job queue with BBC monotonic fencing.

Rules
- Claim-All-Then-Close: one short transaction claims a bounded batch, then the
  connection is closed before any external work.
- Every claim / takeover / reap bumps fencing_token and lease_generation_id.
- Every state-mutating write is `WHERE job_id = %s AND fencing_token = %s`.
  0 rows -> StaleWorkerError, raised before any outbound side effect.
- No idle polling: an empty claim returns [] and the caller exits.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable

import psycopg

from . import cu_guard
from .db import Database
from .errors import CoreOSError, StaleWorkerError

PRE_DISPATCH_STATES = ("CLAIMED", "AUTHORIZED")


@dataclass
class Job:
    job_id: str
    branch: str
    account_id: str
    prospect_key: str
    contact_hmac: str
    jurisdiction: str
    platform: str
    channel: str
    action: str
    state: str
    fencing_token: int
    lease_generation_id: str | None
    lease_owner: str | None
    payload: dict[str, Any]

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Job":
        return cls(
            job_id=row["job_id"], branch=row["branch"], account_id=row["account_id"],
            prospect_key=row["prospect_key"], contact_hmac=row["contact_hmac"],
            jurisdiction=row["jurisdiction"], platform=row["platform"], channel=row["channel"],
            action=row["action"], state=row["state"], fencing_token=int(row["fencing_token"]),
            lease_generation_id=str(row["lease_generation_id"]) if row["lease_generation_id"] else None,
            lease_owner=row["lease_owner"], payload=row["payload_json"] or {},
        )


MAX_PAYLOAD_BYTES = 64 * 1024  # one job carries one message, never a file


def enqueue(db: Database, *, job_id: str, branch: str, account_id: str, prospect_key: str,
            contact_hmac: str, jurisdiction: str = "UNKNOWN", platform: str = "mail",
            channel: str = "mail", action: str = "send", payload: dict | None = None) -> bool:
    """Insert a QUEUED job. Re-enqueue of the same job_id is a no-op (returns False).

    A payload over MAX_PAYLOAD_BYTES of JSON is refused the same way (returns False, nothing stored).
    """
    body = json.dumps(payload or {})
    if len(body.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        return False
    with db.session() as conn:
        cur = conn.execute(
            """INSERT INTO mbc_jobs (job_id, branch, account_id, prospect_key, contact_hmac,
                                     jurisdiction, platform, channel, action, payload_json)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (job_id) DO NOTHING""",
            (job_id, branch, account_id, prospect_key, contact_hmac, jurisdiction.upper(),
             platform, channel, action, body),
        )
        return cur.rowcount == 1


CLAIM_SQL = """
WITH picked AS (
    SELECT job_id FROM mbc_jobs
    WHERE scheduled_at <= now()
      AND (state = 'QUEUED'
           OR (state IN ('CLAIMED','AUTHORIZED') AND lease_expires_at < now()))
    ORDER BY scheduled_at, job_id
    LIMIT %(limit)s
    FOR UPDATE SKIP LOCKED
)
UPDATE mbc_jobs j
   SET state = 'CLAIMED',
       lease_owner = %(worker)s,
       lease_expires_at = now() + make_interval(secs => %(ttl)s),
       fencing_token = j.fencing_token + 1,
       lease_generation_id = gen_random_uuid(),
       updated_at = now()
  FROM picked
 WHERE j.job_id = picked.job_id
RETURNING j.*
"""


def claim_batch(db: Database, worker_id: str, batch_size: int, *,
                used_cu_hours: float | None, lease_ttl_s: int = 120) -> list[Job]:
    """Claim-All-Then-Close. The CU guard decides the batch size (fail closed at 85 %+)."""
    state = cu_guard.evaluate(used_cu_hours, batch_size)
    if not state.allow_new_claims or state.claim_limit <= 0:
        return []
    with db.session() as conn:
        rows = conn.execute(CLAIM_SQL, {"limit": state.claim_limit, "worker": worker_id,
                                        "ttl": lease_ttl_s}).fetchall()
    # connection is closed here: external work happens with no open DB connection
    return [Job.from_row(r) for r in sorted(rows, key=lambda r: r["job_id"])]


def _raise_zero_rows(conn: psycopg.Connection, job_id: str, token: int, wanted: str) -> None:
    row = conn.execute("SELECT fencing_token, state FROM mbc_jobs WHERE job_id = %s",
                       (job_id,)).fetchone()
    if row is None or int(row["fencing_token"]) != token:
        raise StaleWorkerError(job_id, token)
    raise CoreOSError(f"job {job_id}: illegal transition {row['state']} -> {wanted} (or lease expired)")


def fenced_set_state(conn: psycopg.Connection, job_id: str, fencing_token: int, new_state: str,
                     from_states: Iterable[str], *, require_live_lease: bool) -> None:
    """Owner-checked write. Raises StaleWorkerError when the token was superseded."""
    lease_clause = "AND lease_expires_at > now()" if require_live_lease else ""
    cur = conn.execute(
        f"""UPDATE mbc_jobs SET state = %s, updated_at = now()
            WHERE job_id = %s AND fencing_token = %s AND state = ANY(%s) {lease_clause}""",
        (new_state, job_id, fencing_token, list(from_states)),
    )
    if cur.rowcount == 0:
        _raise_zero_rows(conn, job_id, fencing_token, new_state)


def assert_fence(conn: psycopg.Connection, job_id: str, fencing_token: int) -> None:
    """Read-only fence check (FOR UPDATE) used right before an outbound side effect."""
    row = conn.execute(
        "SELECT fencing_token FROM mbc_jobs WHERE job_id = %s FOR UPDATE", (job_id,)
    ).fetchone()
    if row is None or int(row["fencing_token"]) != fencing_token:
        raise StaleWorkerError(job_id, fencing_token)


JOB_FIELDS = ("branch", "account_id", "prospect_key", "contact_hmac", "jurisdiction", "platform", "channel", "action")


def unchanged(conn: psycopg.Connection, job: Job) -> bool:
    """True when the worker's copy still is the stored job: same recipient, account, country and message."""
    row = conn.execute("SELECT * FROM mbc_jobs WHERE job_id = %s", (job.job_id,)).fetchone()
    return (row is not None and all(getattr(job, name) == row[name] for name in JOB_FIELDS)
            and job.payload == (row["payload_json"] or {}))


REAP_SQL = """
UPDATE mbc_jobs
   SET state = 'RECONCILIATION_REQUIRED',
       fencing_token = fencing_token + 1,
       lease_generation_id = gen_random_uuid(),
       lease_owner = NULL,
       lease_expires_at = NULL,
       updated_at = now()
 WHERE state = 'DISPATCHING' AND lease_expires_at < now()
RETURNING job_id, fencing_token
"""


def reap_expired_dispatches(db: Database) -> list[str]:
    """A worker died mid-dispatch: the job is UNKNOWN, never retried blindly.

    The fencing bump makes the dead worker's late writes fail with StaleWorkerError.
    """
    reaped = []
    with db.session() as conn:
        for row in conn.execute(REAP_SQL).fetchall():
            key = conn.execute("SELECT idempotency_key FROM idempotency_keys WHERE job_id = %s",
                               (row["job_id"],)).fetchone()
            ikey = key["idempotency_key"] if key else f"missing:{row['job_id']}"
            token = int(row["fencing_token"])
            conn.execute(
                """INSERT INTO execution_ledger (job_id, idempotency_key, from_state, to_state, fencing_token, reason)
                   VALUES (%s,%s,'DISPATCHING','UNKNOWN',%s,'lease expired mid-dispatch'),
                          (%s,%s,'UNKNOWN','RECONCILIATION_REQUIRED',%s,'awaiting provider sent check')""",
                (row["job_id"], ikey, token, row["job_id"], ikey, token),
            )
            conn.execute("UPDATE idempotency_keys SET state = 'RECONCILIATION_REQUIRED', updated_at = now() "
                         "WHERE job_id = %s", (row["job_id"],))
            reaped.append(row["job_id"])
    return reaped


def get_job(db: Database, job_id: str) -> Job | None:
    with db.session() as conn:
        row = conn.execute("SELECT * FROM mbc_jobs WHERE job_id = %s", (job_id,)).fetchone()
    return Job.from_row(row) if row else None
