"""Neon Idle-Zero-Poll contract.

Neon Free auto-suspends compute after 5 idle minutes. That only happens if the app keeps
no connection open and runs no polling query while idle. Callers feed this verifier the
connection / query events of a window plus a live connection count; any unknown figure
fails the check (fail closed).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

AUTO_SUSPEND_S = 300
ACTIVITY_KINDS = {"connect", "query", "poll"}
KNOWN_KINDS = ACTIVITY_KINDS | {"close"}


class IdlePollViolation(Exception):
    """The app touched Neon during an idle window, or left a connection open."""


@dataclass(frozen=True)
class IdleReport:
    ok: bool
    active_connections: int
    activity_in_window: int
    idle_seconds: float
    suspend_eligible: bool
    reason: str


def verify_idle_window(events: Iterable[tuple[float, str]], window_start_s: float, window_end_s: float,
                       active_connections: int | None) -> IdleReport:
    """events: (timestamp_s, kind). Zero connect/query/poll inside the window and zero open
    connections are required. suspend_eligible needs the idle window to be >= 5 minutes."""
    if (not isinstance(active_connections, int) or isinstance(active_connections, bool)
            or active_connections < 0 or window_end_s < window_start_s):
        return IdleReport(False, -1, -1, 0.0, False, "TELEMETRY_MISSING")
    activity = 0
    for ts, kind in events:
        if kind not in KNOWN_KINDS:
            return IdleReport(False, active_connections, -1, 0.0, False, "UNKNOWN_EVENT")
        if kind in ACTIVITY_KINDS and window_start_s <= ts <= window_end_s:
            activity += 1
    idle = float(window_end_s - window_start_s)
    if active_connections:
        return IdleReport(False, active_connections, activity, idle, False, "CONNECTION_OPEN")
    if activity:
        return IdleReport(False, 0, activity, idle, False, "POLLED_WHILE_IDLE")
    return IdleReport(True, 0, 0, idle, idle >= AUTO_SUSPEND_S, "IDLE_ZERO_POLL")


def assert_idle(report: IdleReport) -> None:
    if not report.ok:
        raise IdlePollViolation(report.reason)


LIVE_CONNECTIONS_SQL = ("SELECT count(*) AS n FROM pg_stat_activity "
                        "WHERE datname = %s AND pid <> pg_backend_pid()")


def settled_connection_count(admin_conn, dbname: str, *, timeout_s: float = 10.0, step_s: float = 0.02,
                             clock=None, sleep=None) -> int:
    """Open connections once the server has finished closing the ones the client already closed.

    A backend leaves pg_stat_activity a moment after its client disconnects, so a read straight after close()
    can still count it. This reads until the count is 0 or the deadline passes, and returns the last count:
    a session that is really still open is still reported (fail closed), it is only waited for.
    """
    import time
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    deadline = clock() + timeout_s
    while True:
        admin_conn.execute("SELECT pg_stat_clear_snapshot()")
        count = live_connection_count(admin_conn, dbname)
        if count == 0 or clock() >= deadline:
            return count
        sleep(step_s)


def live_connection_count(admin_conn, dbname: str) -> int:
    """Open connections to `dbname`, read from an admin connection (the checker itself excluded)."""
    row = admin_conn.execute(LIVE_CONNECTIONS_SQL, (dbname,)).fetchone()
    value = row["n"] if isinstance(row, dict) else row[0]
    return int(value)
