"""Live telemetry signals in Postgres (migration 005, telemetry_signals): Neon CU, Drive / R2 backups, watchdog.

Writers upsert one row per signal, atomically, and never move a signal back in time. Readers turn the row into a
state and fail closed: no row = UNKNOWN, a row older than its TTL = STALE, a database error = UNKNOWN. Nothing
here ever reports OK without a fresh reading. Free text is scrubbed on ingest: no address, phone, URL or secret.
external_ports() gives the control bridge's ExternalPorts callables; an unknown or stale signal makes the port
raise, which the bridge shows as unavailable.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from ..control_bridge.ports import BackupReading, WatchdogReading
from ..secret_broker import redact

SIGNALS = ("neon_cu", "backup_drive", "backup_r2", "watchdog")
STATUSES = ("OK", "WARN", "FAIL", "NOT_CONNECTED")
TTL_S = {"neon_cu": 2 * 3600, "backup_drive": 26 * 3600, "backup_r2": 26 * 3600, "watchdog": 15 * 60}
_SCRUB = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+|https?://\S+|\+?\d[\d\s().-]{7,}\d|[^\x20-\x7e]"
                    r"|\b(?:sk|pk|rk|ghp|gho|ghs|xox[abpr])[-_][A-Za-z0-9_-]{8,}|\bAKIA[0-9A-Z]{12,}"
                    r"|(?i:bearer|token|password|passwd|secret|api[_-]?key)\s*[:=]?\s*\S+|[A-Za-z0-9+/_-]{32,}")

UPSERT = """
INSERT INTO telemetry_signals (signal, status, value_numeric, detail, observed_at, ttl_seconds)
VALUES (%s, %s, %s, %s, %s, %s)
ON CONFLICT (signal) DO UPDATE SET status = EXCLUDED.status, value_numeric = EXCLUDED.value_numeric,
    detail = EXCLUDED.detail, observed_at = EXCLUDED.observed_at, ttl_seconds = EXCLUDED.ttl_seconds, written_at = now()
WHERE telemetry_signals.observed_at <= EXCLUDED.observed_at
"""


def scrub(detail: str | None) -> str | None:
    """Ids and counts only: contact data, links and secrets are cut out, then the text is capped."""
    if detail is None:
        return None
    text = _SCRUB.sub("[removed]", redact(str(detail)))
    return text[:200] or None


def write(db: Any, signal: str, status: str, *, observed_at: datetime, value: float | None = None,
          detail: str | None = None, ttl_s: int | None = None) -> None:
    if signal not in SIGNALS or status not in STATUSES:
        raise ValueError("unknown signal or status")
    if observed_at.tzinfo is None:
        raise ValueError("observed_at needs a timezone")
    if value is not None and not (isinstance(value, (int, float)) and value >= 0):
        raise ValueError("value must be a number >= 0")
    with db.session() as conn:
        conn.execute(UPSERT, (signal, status, value, scrub(detail), observed_at, ttl_s or TTL_S[signal]))


def record_neon_cu(db: Any, used_cu_hours: float, *, at: datetime, budget: float = 100.0) -> None:
    status = "FAIL" if used_cu_hours >= budget * 0.95 else "WARN" if used_cu_hours >= budget * 0.75 else "OK"
    write(db, "neon_cu", status, observed_at=at, value=used_cu_hours)


def record_backup(db: Any, target: str, *, ok: bool | None, at: datetime, detail: str | None = None) -> None:
    """ok=None = that target is not connected (R2 until its secrets exist)."""
    status = "NOT_CONNECTED" if ok is None else "OK" if ok else "FAIL"
    write(db, f"backup_{target}", status, observed_at=at, detail=detail)


def record_watchdog(db: Any, *, healthy: bool, at: datetime, detail: str | None = None) -> None:
    write(db, "watchdog", "OK" if healthy else "FAIL", observed_at=at, detail=detail)


def read(db: Any, signal: str, now: datetime) -> dict[str, Any]:
    """{"state": OK | WARN | FAIL | NOT_CONNECTED | STALE | UNKNOWN, ...}. Never raises."""
    try:
        with db.session() as conn:
            row = conn.execute("SELECT status, value_numeric, detail, observed_at, ttl_seconds FROM telemetry_signals "
                               "WHERE signal = %s", (signal,)).fetchone()
    except Exception:  # noqa: BLE001 - no reading = unknown, never healthy
        return {"state": "UNKNOWN", "reason": "TELEMETRY_UNAVAILABLE"}
    if row is None:
        return {"state": "UNKNOWN", "reason": "NEVER_REPORTED"}
    if row["observed_at"] + timedelta(seconds=row["ttl_seconds"]) < now or row["observed_at"] > now + timedelta(minutes=5):
        return {"state": "STALE", "reason": "READING_TOO_OLD", "observed_at": row["observed_at"]}
    value = None if row["value_numeric"] is None else float(row["value_numeric"])
    return {"state": row["status"], "value": value, "detail": row["detail"], "observed_at": row["observed_at"]}


class SignalUnavailable(Exception):
    """A port asked for a signal that is unknown or stale."""


def external_ports(db: Any, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict[str, Callable]:
    def fresh(signal: str) -> dict[str, Any]:
        got = read(db, signal, clock())
        if got["state"] in ("UNKNOWN", "STALE"):
            raise SignalUnavailable(f"{signal}: {got['state']}")
        return got

    def neon_used_cu_hours() -> float:
        got = fresh("neon_cu")
        if got["value"] is None:
            raise SignalUnavailable("neon_cu: no value")
        return got["value"]

    def watchdog() -> WatchdogReading:
        got = fresh("watchdog")
        return WatchdogReading("HEALTHY" if got["state"] == "OK" else "GATEWAY_DEGRADED", got.get("detail"),
                               got["observed_at"])

    def backups() -> list[BackupReading]:
        out = []
        for target in ("drive", "r2"):
            got = read(db, f"backup_{target}", clock())
            status = {"OK": "OK", "FAIL": "FAILED"}.get(got["state"], "UNKNOWN")  # stale / not connected: UNKNOWN
            out.append(BackupReading(target, status, got.get("observed_at") if status == "OK" else None))
        return out

    return {"neon_used_cu_hours": neon_used_cu_hours, "watchdog": watchdog, "backups": backups}
