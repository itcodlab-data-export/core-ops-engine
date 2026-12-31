"""Reconciliation screen: keyset pages of 50 and the state of one dispatched job.

One cursor holds the last position of all three lists. Keyset paging stays cheap on long
tables and never repeats or skips a row when new ones arrive.
"""
from __future__ import annotations

from typing import Any

import psycopg

from .errors import NotFoundError
from .refs import decode_cursor, encode_cursor, safe_ref

PAGE = 50
EVIDENCE_HOURS = 24
START = {"d": 2 ** 63 - 1, "l": 2 ** 63 - 1, "q": ""}


def provider_checks(conn: psycopg.Connection, job_ids: list[str]) -> dict[tuple[str, str], str]:
    """SENT once means SENT for good. NOT_SENT must be the newest answer and at most 24 h old."""
    rows = conn.execute(
        "SELECT job_id, idempotency_key, bool_or(result = 'SENT') AS sent, "
        "(array_agg(result ORDER BY check_id DESC))[1] = 'NOT_SENT' AS not_sent, "
        "(array_agg(checked_at ORDER BY check_id DESC))[1] > now() - make_interval(hours => %s) AS fresh "
        "FROM control_provider_checks WHERE job_id = ANY(%s) GROUP BY job_id, idempotency_key",
        (EVIDENCE_HOURS, job_ids)).fetchall()
    return {(r["job_id"], r["idempotency_key"]):
            "SENT" if r["sent"] else "NOT_SENT" if r["not_sent"] and r["fresh"] else "UNKNOWN" for r in rows}


def provider_check(conn: psycopg.Connection, job_id: str, idempotency_key: str) -> str:
    return provider_checks(conn, [job_id]).get((job_id, idempotency_key), "UNKNOWN")


def find_dispatch(conn: psycopg.Connection, job_id: str, *, lock: bool = False) -> dict[str, Any]:
    sql = ("SELECT j.job_id, j.state, j.fencing_token, k.idempotency_key FROM mbc_jobs j "
           "JOIN idempotency_keys k ON k.job_id = j.job_id WHERE j.job_id = %s")
    row = conn.execute(sql + " FOR UPDATE OF j" if lock else sql, (job_id,)).fetchone()
    if row is None:
        raise NotFoundError("JOB_NOT_FOUND")
    return row


def read_page(conn: psycopg.Connection, cursor: str | None) -> dict[str, Any]:
    at = decode_cursor(cursor) if cursor else START
    decisions = conn.execute(
        "SELECT decision_id, job_id, decision, rule_triggered, jurisdiction, suppression_version, decided_at "
        "FROM policy_decisions WHERE decision_id < %s ORDER BY decision_id DESC LIMIT %s", (at["d"], PAGE)).fetchall()
    # the reaper writes 'missing:<job>' when a job has no key; the C2 model has no place for that row
    ledger = conn.execute(
        "SELECT entry_id, job_id, idempotency_key, from_state, to_state, fencing_token, reason, recorded_at "
        "FROM execution_ledger WHERE entry_id < %s AND idempotency_key ~ '^ik_[0-9a-f]{64}$' "
        "ORDER BY entry_id DESC LIMIT %s", (at["l"], PAGE)).fetchall()
    queue = conn.execute(
        "SELECT j.job_id, k.idempotency_key, j.state, j.branch, j.channel, j.updated_at AS since FROM mbc_jobs j "
        "JOIN idempotency_keys k ON k.job_id = j.job_id WHERE j.state IN ('UNKNOWN','RECONCILIATION_REQUIRED') "
        "AND j.job_id > %s ORDER BY j.job_id LIMIT %s", (at["q"], PAGE)).fetchall()
    checks = provider_checks(conn, [r["job_id"] for r in queue])
    for row in queue:
        row["provider_check"] = checks.get((row["job_id"], row["idempotency_key"]), "UNKNOWN")
    more = any(len(rows) == PAGE for rows in (decisions, ledger, queue))
    end = {"d": decisions[-1]["decision_id"] if decisions else 0, "l": ledger[-1]["entry_id"] if ledger else 0,
           "q": queue[-1]["job_id"] if queue else at["q"]}
    for row in (*decisions, *ledger):
        row["job_id"] = safe_ref(row["job_id"])
    return {"policy_decisions": decisions, "execution_ledger": ledger, "queue": queue,
            "next_cursor": encode_cursor(end) if more else None}
