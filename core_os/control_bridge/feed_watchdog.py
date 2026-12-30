"""Feed 5: the gateway watchdog. A missing probe or an old heartbeat is never shown as healthy."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from .ports import WatchdogReading

REQUIRED_PROBES = ("GATEWAY_ALIVE", "TAILSCALE_UP")
STALE_AFTER_S = 600  # two missed 5-minute heartbeats


def read(reading: WatchdogReading, now: datetime) -> dict[str, Any]:
    probes = {p.name: p for p in reading.probes}
    age = None if reading.heartbeat_at is None else (now - reading.heartbeat_at).total_seconds()
    stale = age is None or not 0 <= age <= STALE_AFTER_S
    rows = [{"name": n, "result": "UNKNOWN" if n not in probes else "UP" if probes[n].ok is True else "DOWN",
             "latency_ms": probes[n].latency_ms if n in probes else None} for n in REQUIRED_PROBES]
    up = all(r["result"] == "UP" for r in rows)
    if reading.state == "GATEWAY_DEGRADED":
        state = "GATEWAY_DEGRADED"
    else:
        state = "HEALTHY" if reading.state == "HEALTHY" and up and not stale else "UNKNOWN"
    return {"state": state, "degraded": reading.state == "GATEWAY_DEGRADED", "reason": reading.reason,
            "heartbeat_at": reading.heartbeat_at, "heartbeat_age_s": None if age is None else max(0, round(age)),
            "heartbeat_stale": stale, "probes": rows}
