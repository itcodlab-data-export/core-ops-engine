"""Transactional outbox -> EAC /sync dispatcher (idempotent, bounded retries, DLQ).

Watermark rule (fail closed): the watermark sent to EAC never passes the oldest
event that EAC has not received (PENDING or DLQ). A stuck or poison event
therefore freezes the watermark, EAC goes stale and every dispatch HOLDs.
Run a single dispatcher at a time (CI / cron concurrency group).
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

import psycopg

from .db import Database
from .eac import EACClient
from .errors import EACUnavailable

TOPICS = {"eac.suppress", "eac.lock", "eac.unlock", "eac.kill_switch"}
COMMIT_SAFETY_MS = 5_000


def emit(conn: psycopg.Connection, topic: str, payload: dict[str, Any], event_id: str | None = None) -> str:
    """Write an outbox record inside the caller's transaction."""
    if topic not in TOPICS:
        raise ValueError(f"unknown outbox topic {topic}")
    eid = event_id or f"{topic}:{uuid.uuid4()}"
    conn.execute(
        "INSERT INTO transactional_outbox (event_id, topic, payload_json) VALUES (%s,%s,%s) "
        "ON CONFLICT (event_id) DO NOTHING",
        (eid, topic, json.dumps(payload)),
    )
    return eid


@dataclass
class DispatchReport:
    pushed: int
    dlq: int
    failed: bool
    watermark_ms: int | None


def _validate(topic: str, p: Any) -> str | None:
    if not isinstance(p, dict):
        return "payload not an object"
    need = {"eac.suppress": ("contact_hmac", "suppression_version"),
            "eac.lock": ("prospect_key", "job_id", "fencing_token", "expires_at_ms"),
            "eac.unlock": ("prospect_key", "job_id"),
            "eac.kill_switch": ("on",)}.get(topic)
    if need is None:
        return f"unknown topic {topic}"
    missing = [k for k in need if k not in p]
    if missing:
        return f"missing {','.join(missing)}"
    if topic == "eac.kill_switch" and not isinstance(p["on"], bool):
        return "on must be bool"
    return None


def run_once(db: Database, eac: EACClient, *, batch_size: int = 200, max_retries: int = 5,
             attempts: int = 2) -> DispatchReport:
    # 1) short read transaction, then close
    with db.session() as conn:
        now_ms = conn.execute("SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint AS ms").fetchone()["ms"]
        counter = conn.execute("SELECT version FROM suppression_version_counter WHERE id = 1").fetchone()["version"]
        rows = conn.execute(
            "SELECT outbox_id, event_id, topic, payload_json, retry_count, "
            "(extract(epoch FROM created_at) * 1000)::bigint AS created_ms "
            "FROM transactional_outbox WHERE status = 'PENDING' ORDER BY outbox_id LIMIT %s",
            (batch_size,),
        ).fetchall()
        poison = {r["outbox_id"]: err for r in rows if (err := _validate(r["topic"], r["payload_json"]))}
        good = [r for r in rows if r["outbox_id"] not in poison]
        good_ids = [r["outbox_id"] for r in good]
        switch = conn.execute(  # the newest switch event of all, not the newest in this batch: a late or requeued OFF
            "SELECT outbox_id, (payload_json->'on') = 'true'::jsonb AS on FROM transactional_outbox "  # never wins
            "WHERE topic = 'eac.kill_switch' AND jsonb_typeof(payload_json->'on') = 'boolean' "
            "ORDER BY outbox_id DESC LIMIT 1").fetchone()
        left = conn.execute(
            "SELECT min((extract(epoch FROM created_at) * 1000)::bigint) AS ms, "
            "min(CASE WHEN topic = 'eac.suppress' THEN (payload_json->>'suppression_version')::bigint END) AS v "
            "FROM transactional_outbox WHERE status IN ('PENDING','DLQ') AND NOT (outbox_id = ANY(%s))",
            (good_ids,),
        ).fetchone()
    if poison:
        with db.session() as conn:
            for oid, err in poison.items():
                conn.execute("UPDATE transactional_outbox SET status = 'DLQ', dlq_reason = %s "
                             "WHERE outbox_id = %s AND status = 'PENDING'", (f"POISON:{err}", oid))

    watermark = now_ms - COMMIT_SAFETY_MS
    if left["ms"] is not None:
        watermark = min(watermark, int(left["ms"]) - 1)
    version = int(counter)
    if left["v"] is not None:
        version = min(version, int(left["v"]) - 1)
    payload: dict[str, Any] = {"watermark_ms": int(watermark), "suppression_version": version,
                               "suppress": [], "locks_upsert": [], "locks_release": []}
    for r in good:
        p = r["payload_json"]
        if r["topic"] == "eac.suppress":
            payload["suppress"].append(p["contact_hmac"])
        elif r["topic"] == "eac.lock":
            payload["locks_upsert"].append({k: p[k] for k in ("prospect_key", "job_id", "fencing_token", "expires_at_ms")})
        elif r["topic"] == "eac.unlock":
            payload["locks_release"].append({"prospect_key": p["prospect_key"], "job_id": p["job_id"]})
        elif r["topic"] == "eac.kill_switch":
            payload["kill_switch"], payload["kill_switch_version"] = switch["on"], int(switch["outbox_id"])

    # 2) synchronous push, bounded attempts, no DB connection open
    ok = False
    for _ in range(max(1, attempts)):
        try:
            eac.sync(payload)
            ok = True
            break
        except EACUnavailable:
            continue

    # 3) short write transaction
    dlq = len(poison)
    with db.session() as conn:
        if ok and good_ids:
            conn.execute("UPDATE transactional_outbox SET status = 'PROCESSED', processed_at = now() "
                         "WHERE outbox_id = ANY(%s) AND status = 'PENDING'", (good_ids,))
        elif not ok and good_ids:
            conn.execute("UPDATE transactional_outbox SET retry_count = retry_count + 1 "
                         "WHERE outbox_id = ANY(%s) AND status = 'PENDING'", (good_ids,))
            cur = conn.execute("UPDATE transactional_outbox SET status = 'DLQ', dlq_reason = 'EAC_UNREACHABLE' "
                               "WHERE outbox_id = ANY(%s) AND status = 'PENDING' AND retry_count >= %s",
                               (good_ids, max_retries))
            dlq += cur.rowcount
    return DispatchReport(pushed=len(good_ids) if ok else 0, dlq=dlq, failed=not ok,
                          watermark_ms=int(watermark) if ok else None)


def requeue_dlq(db: Database, event_id: str) -> bool:
    """Operator action after a DLQ root cause is fixed."""
    with db.session() as conn:
        cur = conn.execute("UPDATE transactional_outbox SET status = 'PENDING', retry_count = 0, dlq_reason = NULL "
                           "WHERE event_id = %s AND status = 'DLQ'", (event_id,))
        return cur.rowcount == 1


def set_kill_switch(db: Database, on: bool) -> str:
    with db.session() as conn:
        return emit(conn, "eac.kill_switch", {"on": on})
