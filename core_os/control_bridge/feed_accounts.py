"""Feeds 2 and 4, per account: the 3-strike ladder and the use of every rate limit.

Both use the same events and ceilings as the shield, so the screen shows what the gates enforce.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from .. import safety_guard as guard
from .. import shield
from ..db import Database

STATES = {0: "CLEAR", 1: "STRIKE_1", 2: "STRIKE_2"}
RETIRED = "RETIRED_MANUAL_REVIEW"
WINDOWS = ("hourly", "daily", "weekly")

_STRIKES = """
SELECT p.account_id, p.platform, p.status, now() AS now,
       ARRAY(SELECT occurred_at FROM account_events e WHERE e.account_id = p.account_id AND e.kind = 'CHALLENGE'
             ORDER BY occurred_at) AS strikes
  FROM account_pools p WHERE p.account_id > %s ORDER BY p.account_id LIMIT %s
"""

_USAGE = """
WITH page AS (
    SELECT account_id, platform FROM account_pools WHERE account_id > %(after)s ORDER BY account_id LIMIT %(limit)s
), sent AS (
    SELECT s.account_id, s.occurred_at AS at,
           EXISTS (SELECT 1 FROM account_events o WHERE o.account_id = s.account_id AND o.job_id = s.job_id
                      AND o.kind IN ('DELIVERED','REPLIED','REJECTED')) AS answered
      FROM account_events s JOIN page USING (account_id)
     WHERE s.kind = 'ATTEMPT' AND s.occurred_at > now() - make_interval(days => %(days)s)
)
SELECT page.account_id, page.platform,
       count(sent.at) FILTER (WHERE at > now() - interval '1 hour')   AS hourly,
       count(sent.at) FILTER (WHERE at > now() - interval '24 hours') AS daily,
       count(sent.at) FILTER (WHERE at > now() - interval '7 days')   AS weekly,
       count(sent.at) FILTER (WHERE NOT answered)                     AS pending
  FROM page LEFT JOIN sent USING (account_id) GROUP BY page.account_id, page.platform ORDER BY page.account_id
"""


def ladder(strikes: list[datetime], retired: bool, now: datetime) -> dict[str, Any]:
    """Where the account stands now. A strike is forgotten when its rest plus 14 days have passed."""
    level, until = shield.cooldown_after(strikes)
    if retired or level >= guard.CEILINGS["strikes_to_retire"]:
        return {"state": RETIRED, "strikes": max(level, 0), "cooldown_until": None, "remaining_s": None, "clears_at": None}
    clears = until + timedelta(days=guard.CEILINGS["strike_window_days"]) if until else None
    if clears is None or now > clears:
        return {"state": "CLEAR", "strikes": 0, "cooldown_until": None, "remaining_s": 0, "clears_at": None}
    left = max(0, int((until - now).total_seconds()))
    return {"state": STATES[level], "strikes": level, "cooldown_until": until, "remaining_s": left, "clears_at": clears}


def _page(rows: list[dict[str, Any]], limit: int) -> tuple[list[dict[str, Any]], str | None]:
    return rows[:limit], rows[limit - 1]["account_id"] if len(rows) > limit else None


def strikes(db: Database, after: str, limit: int) -> dict[str, Any]:
    with db.session() as conn:
        rows, cursor = _page(conn.execute(_STRIKES, (after, limit + 1)).fetchall(), limit)
    return {
        "ladder": [{"strike": 1, "cooldown_hours": guard.CEILINGS["strike_1_hours"]},
                   {"strike": 2, "cooldown_hours": guard.CEILINGS["strike_2_hours"]},
                   {"strike": guard.CEILINGS["strikes_to_retire"], "cooldown_hours": None}],
        "accounts": [{"account_ref": r["account_id"], "channel": r["platform"],
                      **ladder(r["strikes"], r["status"] == "RETIRED", r["now"])} for r in rows],
        "next_cursor": cursor,
    }


def _use(window: str, used: int, ceiling: int) -> dict[str, Any]:
    return {"window": window, "used": used, "ceiling": ceiling, "percent": round(used * 100 / ceiling, 1),
            "at_limit": used >= ceiling}


def usage(db: Database, after: str, limit: int) -> dict[str, Any]:
    with db.session() as conn:
        found = conn.execute(_USAGE, {"after": after, "limit": limit + 1,
                                      "days": guard.CEILINGS["pending_days"]}).fetchall()
    rows, cursor = _page(found, limit)
    accounts = []
    for r in rows:
        lane = guard.MAIL if r["platform"] == "mail" else guard.SOCIAL
        windows = [_use(w, r[w], guard.CEILINGS[f"{lane}_{w}"]) for w in WINDOWS]
        windows.append(_use("pending", r["pending"], guard.CEILINGS["pending"]))
        accounts.append({"account_ref": r["account_id"], "channel": r["platform"], "windows": windows})
    return {"accounts": accounts, "next_cursor": cursor}
