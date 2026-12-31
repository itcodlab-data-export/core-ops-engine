"""Reads the rows of feeds 2, 3, 4 and 6 from the core tables. One short session per call, read-only."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from .. import safety_guard as guard
from ..db import Database

Row = dict[str, Any]
MAX_RUNS = 20_000


def _cut(rows: list[Row], limit: int) -> tuple[list[Row], str | None]:
    return rows[:limit], rows[limit - 1]["account_ref"] if len(rows) > limit else None


def strikes(db: Database, after: str = "", limit: int = 100) -> tuple[list[Row], str | None, datetime]:
    """Strikes with the jurisdiction of the challenged job. A job that is gone gives None."""
    with db.session() as conn:
        now = conn.execute("SELECT now() AS now").fetchone()["now"]
        rows = conn.execute("SELECT account_id AS account_ref, platform AS channel, status = 'RETIRED' AS retired "
                            "FROM account_pools WHERE account_id > %s ORDER BY account_id LIMIT %s", (after, limit + 1)).fetchall()
        found = conn.execute(
            "SELECT e.account_id, e.occurred_at, j.jurisdiction FROM account_events e LEFT JOIN mbc_jobs j ON j.job_id = e.job_id "
            "WHERE e.kind = 'CHALLENGE' AND e.account_id = ANY(%s)", ([r["account_ref"] for r in rows],)).fetchall()
    for row in rows:
        row["strikes"] = [(f["occurred_at"], f["jurisdiction"]) for f in found if f["account_id"] == row["account_ref"]]
    return (*_cut(rows, limit), now)


def usage(db: Database, after: str = "", limit: int = 100) -> tuple[list[Row], str | None]:
    """The same windows and the same meaning of "pending" as core_os/shield.py."""
    with db.session() as conn:
        rows = conn.execute(
            "SELECT p.account_id AS account_ref, p.platform AS channel, "
            " count(s.job_id) FILTER (WHERE s.occurred_at > now() - interval '1 hour') AS hourly, "
            " count(s.job_id) FILTER (WHERE s.occurred_at > now() - interval '24 hours') AS daily, "
            " count(s.job_id) FILTER (WHERE s.occurred_at > now() - interval '7 days') AS weekly, "
            " count(s.job_id) FILTER (WHERE NOT EXISTS (SELECT 1 FROM account_events o WHERE o.account_id = s.account_id "
            "   AND o.job_id = s.job_id AND o.kind IN ('DELIVERED','REPLIED','REJECTED'))) AS pending "
            "FROM account_pools p LEFT JOIN account_events s ON s.account_id = p.account_id AND s.kind = 'ATTEMPT' "
            " AND s.occurred_at > now() - make_interval(days => %s) "
            "WHERE p.account_id > %s GROUP BY p.account_id, p.platform ORDER BY p.account_id LIMIT %s",
            (guard.CEILINGS["pending_days"], after, limit + 1)).fetchall()
    return _cut(rows, limit)


def runs(db: Database, hours: int = 24) -> list[Row]:
    """Shield evaluations, oldest first. Too many to count is an error, not a smaller number."""
    with db.session() as conn:
        rows = conn.execute(
            "SELECT s.stage, s.blocked_json AS blocked, s.evaluated_at AS at, "
            " CASE WHEN j.platform = 'mail' AND j.channel = 'mail' THEN 'mail' ELSE 'social' END AS lane "
            "FROM shield_evaluations s LEFT JOIN mbc_jobs j ON j.job_id = s.job_id "
            "WHERE s.evaluated_at > now() - make_interval(hours => %s) ORDER BY s.evaluated_at, s.evaluation_id LIMIT %s",
            (hours, MAX_RUNS + 1)).fetchall()
    if len(rows) > MAX_RUNS:
        raise OverflowError("too many evaluations for one window")
    return rows


def suppression(db: Database, before: tuple[int, int] | None, limit: int) -> tuple[list[Row], int, int]:
    version, row_id = before or (None, None)
    with db.session() as conn:
        rows = conn.execute(
            "SELECT suppression_id AS row_id, suppression_version, contact_hmac AS contact_key, reason, source, created_at "
            "FROM global_suppression WHERE %(v)s::bigint IS NULL OR (suppression_version, suppression_id) < (%(v)s, %(i)s) "
            "ORDER BY suppression_version DESC, suppression_id DESC LIMIT %(n)s", {"v": version, "i": row_id, "n": limit + 1}).fetchall()
        head = conn.execute("SELECT (SELECT version FROM suppression_version_counter WHERE id = 1) AS version, "
                            "(SELECT count(*) FROM global_suppression) AS total").fetchone()
    return rows, int(head["version"]), int(head["total"])
