"""DST-safe local send windows with IANA ZoneInfo, weekday and holiday aware.

- US with a known state: that state's zone, 09:00-17:00 local, Monday-Friday.
- US with an unknown state: the Golden Overlap only, 11:30-13:30 America/New_York, which is
  inside working hours from the east coast to the west coast.
- IN: Asia/Kolkata 10:00-18:00. UK: Europe/London 09:00-17:00.
- Any other country: never (fail closed). Holidays of the recipient's country are skipped.
"""
from __future__ import annotations

from datetime import datetime, time
from zoneinfo import ZoneInfo

from .holidays import is_holiday

EASTERN, CENTRAL, MOUNTAIN, PACIFIC = "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"
_STATES = {
    EASTERN: "CT DE DC FL GA IN KY ME MD MA MI NH NJ NY NC OH PA RI SC VT VA WV",
    CENTRAL: "AL AR IL IA KS LA MN MS MO NE ND OK SD TN TX WI",
    MOUNTAIN: "CO ID MT NM UT WY",
    PACIFIC: "CA NV OR WA",
    "America/Phoenix": "AZ",
    "America/Anchorage": "AK",
    "Pacific/Honolulu": "HI",
}
US_STATE_TZ = {st: tz for tz, states in _STATES.items() for st in states.split()}
GOLDEN_OVERLAP = (time(11, 30), time(13, 30))
WINDOWS = {"US": (time(9, 0), time(17, 0)), "IN": (time(10, 0), time(18, 0)), "UK": (time(9, 0), time(17, 0))}
COUNTRY_TZ = {"IN": "Asia/Kolkata", "UK": "Europe/London"}


def zone_and_window(country: str, us_state: str | None = None) -> tuple[str, tuple[time, time]] | None:
    if country == "US":
        tz = US_STATE_TZ.get((us_state or "").strip().upper())
        return (tz, WINDOWS["US"]) if tz else (EASTERN, GOLDEN_OVERLAP)
    if country in COUNTRY_TZ:
        return COUNTRY_TZ[country], WINDOWS[country]
    return None


def send_allowed(country: str, now_utc: datetime, us_state: str | None = None) -> bool:
    if now_utc.tzinfo is None:
        raise ValueError("now_utc must be timezone-aware")
    zw = zone_and_window(country, us_state)
    if zw is None:
        return False
    tz, (start, end) = zw
    local = now_utc.astimezone(ZoneInfo(tz))
    if local.weekday() >= 5 or is_holiday(country, local.date()):
        return False
    return start <= local.time().replace(tzinfo=None) < end
