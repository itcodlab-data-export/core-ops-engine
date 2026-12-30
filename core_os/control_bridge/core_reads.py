"""Read-only queries over the core tables. One short session per call; no contact data leaves here."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .. import safety_guard as guard
from ..db import Database

Row = dict[str, Any]
KEY_SHAPE = "^ik_[0-9a-f]{64}$"  # the reaper can log a job that never had a key as "missing:..."


@dataclass(frozen=True)
class KillSwitchState:
    engaged: bool | None  # None = the stored value cannot be read
    changed_at: datetime | None


def kill_switch(db: Database) -> KillSwitchState:
    """The newest kill switch event. With none, the EAC is at its initial value: off."""
    with db.session() as conn:
        row = conn.execute("SELECT payload_json->'on' AS on_value, created_at FROM transactional_outbox "
                           "WHERE topic = 'eac.kill_switch' ORDER BY outbox_id DESC LIMIT 1").fetchone()
    if row is None:
        return KillSwitchState(False, None)
    return KillSwitchState(row["on_value"] if isinstance(row["on_value"], bool) else None, row["created_at"])


def platforms(db: Database) -> list[Row]:
    """One row per platform: can any account send, and which branch freezes are open."""
    with db.session() as conn:
        return conn.execute(
            "SELECT p.platform, "
            " bool_or(p.status = 'ACTIVE' AND (p.cooldown_until IS NULL OR p.cooldown_until <= now()) "
            "         AND f.branch IS NULL) AS sending, "
            " bool_and(f.branch IS NOT NULL) AS all_frozen, "
            " min(f.since) AS frozen_since, "
            " array_agg(DISTINCT f.branch || ':' || f.kinds) FILTER (WHERE f.branch IS NOT NULL) AS frozen "
            "FROM account_pools p LEFT JOIN ("
            "  SELECT branch, platform, min(frozen_at) AS since, string_agg(kind, '+' ORDER BY kind) AS kinds "
            "  FROM branch_freezes WHERE cleared_at IS NULL GROUP BY branch, platform) f "
            "ON f.branch = p.branch AND f.platform = p.platform GROUP BY p.platform ORDER BY p.platform").fetchall()


def waves(db: Database) -> list[Row]:
    with db.session() as conn:
        return conn.execute("SELECT branch, platform, wave FROM branch_waves ORDER BY branch, platform").fetchall()


def accounts(db: Database, limit: int = 500) -> list[Row]:
    """Connected accounts with their warm-up day and today's cap from the pinned ramp."""
    with db.session() as conn:
        rows = conn.execute(
            "SELECT p.platform AS channel, p.account_id AS account_ref, p.status, p.cooldown_until, "
            "CASE WHEN s.warmup_started_at <= now() "
            "     THEN floor(extract(epoch FROM now() - s.warmup_started_at) / 86400)::int END AS warmup_day "
            "FROM account_pools p LEFT JOIN account_shield_state s ON s.account_id = p.account_id "
            "ORDER BY p.account_id LIMIT %s", (limit,)).fetchall()
    for row in rows:
        day, lane = row["warmup_day"], guard.MAIL if row["channel"] == "mail" else guard.SOCIAL
        row["warmup_daily_cap"] = 0 if day is None else next(
            (cap for below, cap in guard.WARMUP_RAMP if day < below), guard.CEILINGS[f"{lane}_daily"])
    return rows


def reconciliation(db: Database, limit: int) -> dict[str, list[Row]]:
    with db.session() as conn:
        decisions = conn.execute(
            "SELECT decision_id, job_id, decision, rule_triggered, jurisdiction, suppression_version, decided_at "
            "FROM policy_decisions ORDER BY decision_id DESC LIMIT %s", (limit,)).fetchall()
        ledger = conn.execute(
            "SELECT entry_id, job_id, idempotency_key, from_state, to_state, fencing_token, reason, recorded_at "
            "FROM execution_ledger WHERE idempotency_key ~ %s ORDER BY entry_id DESC LIMIT %s",
            (KEY_SHAPE, limit)).fetchall()
        queue = conn.execute(
            "SELECT j.job_id, k.idempotency_key, j.state, j.branch, j.platform AS channel, "
            "COALESCE((SELECT max(l.recorded_at) FROM execution_ledger l WHERE l.job_id = j.job_id "
            "          AND l.to_state = 'RECONCILIATION_REQUIRED'), j.updated_at) AS since "
            "FROM mbc_jobs j JOIN idempotency_keys k ON k.job_id = j.job_id "
            "WHERE j.state IN ('UNKNOWN','RECONCILIATION_REQUIRED') AND k.idempotency_key ~ %s "
            "ORDER BY since, j.job_id LIMIT %s", (KEY_SHAPE, limit)).fetchall()
    return {"policy_decisions": decisions, "execution_ledger": ledger, "queue": queue}


def ops(db: Database, a10_source: str | None, limit: int = 100) -> Row:
    with db.session() as conn:
        dev = conn.execute("SELECT event_id, kind, ref, commit_sha, status, recorded_at FROM dev_memory_events "
                           "ORDER BY event_id DESC LIMIT %s", (limit,)).fetchall()
        sup = conn.execute("SELECT (SELECT version FROM suppression_version_counter WHERE id = 1) AS version, "
                           "(SELECT count(*) FROM global_suppression) AS total").fetchone()
        a10 = conn.execute("SELECT event_id, processed_at AS received_at FROM inbox_deduplication WHERE source = %s "
                           "ORDER BY processed_at DESC, event_id LIMIT %s", (a10_source, limit)).fetchall()
    return {"dev_ledger": dev, "suppression": sup, "a10_inbound": a10}
