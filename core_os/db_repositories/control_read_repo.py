"""Read side of the control plane, one method per dashboard screen.

Each call is one tenant transaction. Results are plain dicts with the field names of the C2
models. Missing or old measurements come back as None / UNKNOWN, never as a healthy value.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from core_os.cu_guard import NEON_FREE_CU_HOURS
from core_os.safety_guard import CEILINGS, WARMUP_RAMP

from .connection_pool import NeonConnections
from .refs import safe_ref
from .reconciliation_read import read_page

ADAPTERS = ("mail", "signal", "analytics", "media", "inbound_web")
BACKUP_SYSTEMS = ("AMB", "BDB", "HBC")
FRESH = {"NEON": timedelta(hours=24), "EAC": timedelta(minutes=15), "GATEWAY": timedelta(minutes=15),
         "KV": timedelta(minutes=15)}


class ControlReadRepo:
    def __init__(self, conns: NeonConnections, tenant_id: str) -> None:
        self._conns, self._tenant = conns, tenant_id

    def overview(self) -> dict[str, Any]:
        with self._conns.tenant(self._tenant) as conn:
            switch = conn.execute("SELECT engaged, changed_at FROM control_kill_switch WHERE id = 1").fetchone()
            rows = conn.execute("SELECT reading, value_json, observed_at, now() AS now, "
                                "(extract(epoch FROM now() - observed_at) * 1000)::bigint AS age_ms "
                                "FROM control_system_readings").fetchall()
            counts = conn.execute(
                "SELECT count(*) AS total, count(*) FILTER (WHERE s.paused) AS paused "
                "FROM (SELECT DISTINCT platform FROM account_pools) a "
                "LEFT JOIN control_channel_state s ON s.channel = a.platform").fetchone()
        fresh = {r["reading"]: r for r in rows if r["now"] - r["observed_at"] <= FRESH[r["reading"]]}
        value = {k: fresh[k]["value_json"] if k in fresh else {} for k in FRESH}
        lag = value["EAC"].get("watermark_lag_ms")
        return {
            "kill_switch_engaged": switch["engaged"] if switch else None,
            "kill_switch_changed_at": switch["changed_at"] if switch else None,
            "neon_used_cu_hours": value["NEON"].get("used_cu_hours"),
            "neon_budget_cu_hours": value["NEON"].get("budget_cu_hours", NEON_FREE_CU_HOURS),
            # the lag kept growing since it was measured
            "eac_watermark_lag_ms": None if lag is None else lag + max(0, fresh["EAC"]["age_ms"]),
            "eac_daily_quota_percent": value["EAC"].get("daily_quota_percent"),
            "gateway": {"state": value["GATEWAY"].get("state", "UNKNOWN"), "reason": value["GATEWAY"].get("reason"),
                        "last_heartbeat_at": fresh["GATEWAY"]["observed_at"] if "GATEWAY" in fresh else None},
            "channels": {"active": counts["total"] - counts["paused"], "paused": counts["paused"],
                         "total": counts["total"]},
            "kv_cache": value["KV"].get("status", "UNKNOWN")}

    def gates(self) -> dict[str, Any]:
        with self._conns.tenant(self._tenant) as conn:
            checks = conn.execute("SELECT check_id, name, status, checked_at FROM control_deliverability_results "
                                  "ORDER BY check_id").fetchall()
            waves = conn.execute("SELECT branch, platform, wave FROM branch_waves ORDER BY branch, platform").fetchall()
            channels = conn.execute(
                "SELECT a.platform AS channel, COALESCE(s.paused, FALSE) AS paused, s.reason, s.since "
                "FROM (SELECT DISTINCT platform FROM account_pools) a "
                "LEFT JOIN control_channel_state s ON s.channel = a.platform ORDER BY a.platform").fetchall()
        return {"deliverability": checks, "rollout": waves, "channels": channels}

    def reconciliation(self, cursor: str | None = None) -> dict[str, Any]:
        with self._conns.tenant(self._tenant) as conn:
            return read_page(conn, cursor)

    def approvals(self) -> list[dict[str, Any]]:
        """Live tickets first, then the latest closed ones. Past its deadline = shown as expired."""
        with self._conns.tenant(self._tenant) as conn:
            return conn.execute(
                "SELECT ticket_id, trigger_name AS trigger, CASE WHEN closed_at IS NULL AND deadline <= now() "
                "THEN 'EXPIRED_AUTO_ABORT' ELSE state END AS state, subject_ref, opened_at, deadline, reviewer "
                "FROM control_approval_tickets ORDER BY closed_at IS NOT NULL, opened_at DESC, ticket_id LIMIT 200"
            ).fetchall()

    def channels(self) -> dict[str, Any]:
        with self._conns.tenant(self._tenant) as conn:
            rows = conn.execute(
                "SELECT a.platform, a.account_id, a.status, a.cooldown_until, w.warmup_started_at, now() AS now "
                "FROM account_pools a LEFT JOIN account_shield_state w ON w.account_id = a.account_id "
                "ORDER BY a.platform, a.account_id LIMIT 500").fetchall()
            health = {r["adapter"]: r for r in conn.execute(
                "SELECT adapter, status, checked_at, checked_at > now() - interval '24 hours' AS fresh "
                "FROM control_adapter_health").fetchall()}
        return {
            "channels": [{"channel": r["platform"], "account_ref": safe_ref(r["account_id"]), "status": r["status"],
                          "cooldown_until": r["cooldown_until"], **_warmup(r)} for r in rows],
            "adapters": [{"adapter": a, "checked_at": health[a]["checked_at"] if a in health else None,
                          "status": health[a]["status"] if a in health and health[a]["fresh"] else "UNKNOWN"}
                         for a in ADAPTERS]}

    def ops(self) -> dict[str, Any]:
        with self._conns.tenant(self._tenant) as conn:
            runs = conn.execute(
                "SELECT system, kind, status, performed_at FROM (SELECT *, row_number() OVER (PARTITION BY system, kind "
                "ORDER BY performed_at DESC, run_id DESC) AS n FROM control_backup_runs) r "
                "WHERE n <= 10 ORDER BY performed_at DESC, run_id DESC").fetchall()
            ledger = conn.execute("SELECT event_id, kind, ref, commit_sha, status, recorded_at "
                                  "FROM dev_memory_events ORDER BY event_id DESC LIMIT 50").fetchall()
            suppression = conn.execute(
                "SELECT version, (SELECT count(suppression_id) FROM global_suppression) AS total "
                "FROM suppression_version_counter WHERE id = 1").fetchone()
            inbound = conn.execute("SELECT event_id, processed_at FROM inbox_deduplication "
                                   "WHERE source = 'website_a10' ORDER BY processed_at DESC, event_id LIMIT 50").fetchall()
        return {"backups": [_backup(s, runs) for s in BACKUP_SYSTEMS], "dev_ledger": ledger,
                "suppression": suppression,
                "a10_inbound": [{"event_id": safe_ref(r["event_id"]), "outcome": "PROCESSED",
                                 "received_at": r["processed_at"]} for r in inbound]}


def _warmup(row: dict[str, Any]) -> dict[str, int | None]:
    started, now = row["warmup_started_at"], row["now"]
    if started is None or started > now:
        return {"warmup_day": None, "warmup_daily_cap": 0}  # the shield allows no sends either
    age = now - started
    lane = "mail_daily" if row["platform"] == "mail" else "social_daily"
    cap = next((n for days, n in WARMUP_RAMP if age < timedelta(days=days)), CEILINGS[lane])
    return {"warmup_day": age.days, "warmup_daily_cap": cap}


def _backup(system: str, runs: list[dict[str, Any]]) -> dict[str, Any]:
    mine = [r for r in runs if r["system"] == system]
    backups = [r for r in mine if r["kind"] == "BACKUP"]
    good = next((r["performed_at"] for r in backups if r["status"] == "OK"), None)
    return {"system": system, "status": backups[0]["status"] if backups else "UNKNOWN", "last_backup_at": good,
            "restore_drills": [{"status": r["status"], "performed_at": r["performed_at"]}
                               for r in mine if r["kind"] == "DRILL"]}
