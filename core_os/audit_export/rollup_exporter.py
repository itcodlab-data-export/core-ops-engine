"""Aggregate snapshots of overview, gates and ops: counts, states and percentages only.

No account, job, branch, ticket or contact reference is ever put in. The same snapshot feeds the KV read-only
cache (apps/kv-cache-worker, keys ui:overview / ui:gates / ui:ops) and a flat one-way mirror. Every output
passes pii_guard, and nothing in it may be used to allow or stop a send.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .. import cu_guard
from ..control_bridge.extended_feeds import MAX_PAGE, ExtendedFeeds
from ..control_bridge.ports import EacReading
from ..control_bridge.service_aggregator import ControlBridge
from .pii_guard import assert_clean

SECTIONS = ("overview", "gates", "ops")
KV_PREFIX = "ui:"
KV_TTL_S = 900
KV_MIN_TTL_S = 60  # Workers KV refuses a shorter expirationTtl
MAX_ACCOUNT_PAGES = 50
MAX_LAG_MS = 999_999_999


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pages(read: Any) -> tuple[list[dict[str, Any]], bool]:
    """All account rows of a feed, and whether that is really all of them."""
    rows, after = [], ""
    for _ in range(MAX_ACCOUNT_PAGES):
        data = read(after, MAX_PAGE)["data"]
        rows += data["accounts"]
        after = data["next_cursor"]
        if after is None:
            return rows, True
    return rows, False


def _lag(eac: EacReading | None) -> int | None:
    """Capped at MAX_LAG_MS: the PII guard refuses ten-digit numbers, and a dead sync must still be exported."""
    return None if eac is None or eac.watermark_lag_ms is None else min(eac.watermark_lag_ms, MAX_LAG_MS)


def _overview(bridge: ControlBridge, feeds: ExtendedFeeds) -> dict[str, Any]:
    o, dog = bridge.overview(), feeds.watchdog()
    cu = cu_guard.evaluate(o["neon_used_cu_hours"], 0)
    engaged, eac = o["kill_switch"].engaged, o["eac"]
    return {
        "kill_switch": "UNKNOWN" if engaged is None else "ON" if engaged else "OFF",
        "neon": {"tier": cu.level, "percent": None if o["neon_used_cu_hours"] is None else round(cu.ratio * 100, 1)},
        "eac": {"lag_ms": _lag(eac), "quota_percent": eac.daily_quota_percent if eac else None},
        "gateway": {"connected": dog["connected"], "state": dog["data"]["state"] if dog["data"] else "UNKNOWN"},
        "channels": dict(o["channels"]),
    }


def _gates(feeds: ExtendedFeeds) -> dict[str, Any]:
    matrix = feeds.gate_matrix()["data"]
    strikes, all_strikes = _pages(feeds.strike_ladder)
    usage, all_usage = _pages(feeds.rate_limits)
    windows: dict[str, dict[str, Any]] = {}
    for use in (w for account in usage for w in account["windows"]):
        seen = windows.setdefault(use["window"], {"highest_percent": 0.0, "accounts_at_limit": 0})
        seen["highest_percent"] = max(seen["highest_percent"], use["percent"])
        seen["accounts_at_limit"] += use["at_limit"]
    checks = Counter(c["result"] for c in matrix["deliverability"]["checks"])
    return {
        "window_hours": matrix["window_hours"], "evaluations": matrix["evaluations"],
        "gates": [{"gate": g["gate"], "passed": sum(x["passed"] for x in g["layers"]),
                   "blocked": sum(x["blocked"] for x in g["layers"])} for g in matrix["gates"]],
        "blocking_layers": sorted(x["layer_id"] for g in matrix["gates"] for x in g["layers"] if x["last_result"] == "BLOCK"),
        "deliverability": {k.lower(): checks[k] for k in ("PASS", "FAIL", "UNKNOWN")},
        "strikes": {k.lower(): sum(1 for a in strikes if a["state"] == k)
                    for k in ("CLEAR", "STRIKE_1", "STRIKE_2", "RETIRED_MANUAL_REVIEW")},
        "rate_limits": windows, "all_accounts_counted": all_strikes and all_usage,
    }


def _ops(bridge: ControlBridge) -> dict[str, Any]:
    o = bridge.ops()
    return {
        "backups": {b.system: {"status": b.status, "last_backup_at": _iso(b.last_backup_at),
                               "last_drill": b.drills[0][0] if b.drills else None} for b in o["backups"]},
        "suppression": {"total": o["suppression"]["total"], "version": o["suppression"]["version"]},
        "recent_dev_events": dict(Counter(e["kind"] for e in o["dev_ledger"])),
        "recent_inbound_events": len(o["a10_inbound"]),
    }


def build_snapshot(bridge: ControlBridge) -> dict[str, dict[str, Any]]:
    """Raises instead of exporting a part: a missing database or a leak means no snapshot."""
    feeds, stamp = ExtendedFeeds(bridge), _iso(bridge.clock())
    parts = {"overview": _overview(bridge, feeds), "gates": _gates(feeds), "ops": _ops(bridge)}
    snapshot = {name: {"schema": 1, "authority": "READ_ONLY_NO_AUTH", "generated_at": stamp, **parts[name]} for name in SECTIONS}
    assert_clean(snapshot)
    return snapshot


def kv_entries(snapshot: dict[str, dict[str, Any]], ttl_s: int = KV_TTL_S) -> list[dict[str, Any]]:
    """Bulk-write format of Workers KV. Entries expire, so a stopped exporter ends as a cache miss."""
    if isinstance(ttl_s, bool) or ttl_s < KV_MIN_TTL_S:
        raise ValueError(f"ttl_s must be at least {KV_MIN_TTL_S}")
    assert_clean(snapshot)
    return [{"key": KV_PREFIX + name, "value": json.dumps(snapshot[name], sort_keys=True, allow_nan=False),
             "expiration_ttl": ttl_s} for name in SECTIONS]


def _flat(value: Any, path: str) -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        return [row for k in sorted(value) for row in _flat(value[k], f"{path}.{k}" if path else k)]
    if isinstance(value, list):
        if all(isinstance(x, str) for x in value):
            return [(path, " ".join(value))]
        return [row for i, x in enumerate(value) for row in _flat(x, f"{path}.{i}")]
    return [(path, value)]


def mirror_rows(snapshot: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per figure for a tracker or sheet. One way only: nothing is ever read back."""
    assert_clean(snapshot)
    return [{"section": name, "metric": metric, "value": value, "generated_at": snapshot[name]["generated_at"]}
            for name in SECTIONS for metric, value in _flat(snapshot[name], "")
            if metric not in ("schema", "authority", "generated_at")]
