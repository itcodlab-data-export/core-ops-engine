"""One-line health digest made of numbers only.

The scrubber works from an allow-list: a line that is not exactly this digest shape is refused. Every number has a
size limit too short to hold a phone number, so personal data or a secret cannot fit in any field.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime

from ..errors import CoreOSError

try:  # the same error type as the alert router once both are merged
    from ..heartbeat.scrubber import AlertPiiLeakError
except ImportError:
    class AlertPiiLeakError(CoreOSError):  # type: ignore[no-redef]
        """Outgoing alert text holds something other than the allowed numbers. Nothing was sent."""

BACKUP_MAX_HOURS, DB_LIMIT_MB, DB_ALERT_MB, CU_ALERT_PERCENT = 48, 1000, 750, 75
SLOTS, KEEPALIVE_DAYS = 4, 45
_N = r"(?:\d{1,6}|n/a)"
LINE = re.compile(rf"(?:OK|CHECK) \| backup (?:\d{{1,6}}\.\d|n/a) h \| slots (?:[0-4]|n/a)/4 \| DB {_N}/1000 MB"
                  rf" \| CU {_N}% \| idle {_N} d(?: \| KEEPALIVE_REQUIRED)?(?: \| ATTENTION [a-z,]{{2,40}})?", re.ASCII)
FIELDS = ("backup", "slots", "db", "cu", "idle")


@dataclass(frozen=True)
class Metrics:
    """None = could not be read."""
    backup_age_hours: float | None
    slots_used: int | None
    db_mb: float | None
    cu_percent: float | None
    days_since_commit: int | None


def assert_numeric_line(text: str) -> str:
    if not LINE.fullmatch(text):
        raise AlertPiiLeakError("alert blocked: the text is not a numbers-only digest")
    return text


def _usable(value: object) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and 0 <= value < 999_999)


def keepalive_required(m: Metrics) -> bool:
    """GitHub pauses scheduled workflows of a public repo after 60 idle days."""
    return _usable(m.days_since_commit) and m.days_since_commit >= KEEPALIVE_DAYS


def problems(m: Metrics) -> list[str]:
    """Fields past their limit or unreadable. An absent CU figure alone is not a problem: it has no source yet."""
    healthy = {
        "backup": _usable(m.backup_age_hours) and m.backup_age_hours <= BACKUP_MAX_HOURS,
        "slots": _usable(m.slots_used) and m.slots_used == SLOTS,
        "db": _usable(m.db_mb) and m.db_mb < DB_ALERT_MB,
        "cu": m.cu_percent is None or (_usable(m.cu_percent) and m.cu_percent < CU_ALERT_PERCENT),
        "idle": _usable(m.days_since_commit) and not keepalive_required(m),
    }
    return [name for name in FIELDS if not healthy[name]]


def build(m: Metrics) -> str:
    def show(value: float | None, digits: int = 0) -> str:
        if not _usable(value):
            return "n/a"
        scale = 10 ** digits  # round up, so a value just past a limit never looks like the limit
        return f"{math.ceil(round(value * scale, 6)) / scale:.{digits}f}"

    bad = problems(m)
    slots = m.slots_used if _usable(m.slots_used) and m.slots_used in range(SLOTS + 1) else None
    line = (f"{'CHECK' if bad else 'OK'} | backup {show(m.backup_age_hours, 1)} h | slots {show(slots)}/{SLOTS}"
            f" | DB {show(m.db_mb)}/{DB_LIMIT_MB} MB | CU {show(m.cu_percent)}% | idle {show(m.days_since_commit)} d"
            + (" | KEEPALIVE_REQUIRED" if keepalive_required(m) else "")
            + (f" | ATTENTION {','.join(bad)}" if bad else ""))
    return assert_numeric_line(line)


def days_since(last_commit: datetime, now: datetime) -> int:
    """Whole idle days. A commit dated in the future gives a negative number, which shows as unreadable."""
    return (now - last_commit).days
