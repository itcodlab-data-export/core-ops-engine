"""Feed 2: the 3-strike ladder of every account: 72 h, then 14 days, then RETIRED_MANUAL_REVIEW.

The account state is the one the shield enforces (shield.cooldown_after). `regions` splits the same strikes by the
jurisdiction of the challenged job. It shows where trouble comes from; no gate reads it, and it never looks better
than the account: a retired account is retired everywhere.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

from .. import safety_guard as guard
from .. import shield

RETIRED = "RETIRED_MANUAL_REVIEW"
_REGION = re.compile(r"[A-Z]{2,7}")


def state(strikes: Iterable[datetime], now: datetime, retired: bool = False) -> dict[str, Any]:
    times = sorted(strikes)
    if any(t.tzinfo is None for t in (*times, now)):
        raise ValueError("strike times need a timezone")
    if times and times[-1] > now:
        raise ValueError("a strike lies in the future")
    level, until = shield.cooldown_after(times)
    if retired or level >= guard.CEILINGS["strikes_to_retire"]:
        return {"state": RETIRED, "strikes": level, "cooldown_until": None, "remaining_s": None, "clears_at": None}
    clears = until + timedelta(days=guard.CEILINGS["strike_window_days"]) if until else None
    if clears is None or now > clears:
        return {"state": "CLEAR", "strikes": 0, "cooldown_until": None, "remaining_s": 0, "clears_at": None}
    return {"state": f"STRIKE_{level}", "strikes": level, "cooldown_until": until,
            "remaining_s": max(0, int((until - now).total_seconds())), "clears_at": clears}


def account(row: Mapping[str, Any], now: datetime) -> dict[str, Any]:
    """row: account_ref, channel, retired, strikes = [(time, jurisdiction or None), ...]"""
    overall = state((at for at, _ in row["strikes"]), now, row["retired"] is not False)
    regions: dict[str, list[datetime]] = {}
    for at, region in row["strikes"]:
        regions.setdefault(region if region and _REGION.fullmatch(region) else "UNKNOWN", []).append(at)
    return {"account_ref": row["account_ref"], "channel": row["channel"], **overall, "regions": [
        {"region": r, **{k: v for k, v in state(regions[r], now, overall["state"] == RETIRED).items() if k != "clears_at"}}
        for r in sorted(regions)]}


def build(rows: Iterable[Mapping[str, Any]], now: datetime, next_cursor: str | None = None) -> dict[str, Any]:
    c = guard.CEILINGS
    return {"ladder": [{"strike": 1, "cooldown_hours": c["strike_1_hours"]}, {"strike": 2, "cooldown_hours": c["strike_2_hours"]},
                       {"strike": c["strikes_to_retire"], "cooldown_hours": None}],
            "accounts": [account(r, now) for r in rows], "next_cursor": next_cursor}
