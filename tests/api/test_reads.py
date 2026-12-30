"""The read screens."""
import pytest

from core_os import safety_guard as guard

from . import fakes


def test_healthz_is_public_and_minimal(app, anon):
    r = anon.get("http://api.test/healthz")
    assert (r.status_code, r.json()) == (200, {"status": "ok"})


def test_exact_route_set(app):
    ops = {(m.upper(), p.removeprefix("/api/v1/control")) for p, v in app.openapi()["paths"].items() for m in v}
    assert ops == {("GET", "/healthz"), ("GET", "/overview"), ("POST", "/kill-switch"), ("GET", "/gates"),
                   ("POST", "/channels/{channel}/pause"), ("GET", "/reconciliation"),
                   ("POST", "/reconciliation/{job_id}/resolve"), ("GET", "/approvals"),
                   ("POST", "/approvals/{ticket_id}/action"), ("GET", "/channels"), ("POST", "/onboarding/start"),
                   ("GET", "/ops")}


def test_docs_are_not_served(admin):
    assert [admin.get(f"http://api.test/{p}").status_code for p in ("docs", "redoc", "openapi.json")] == [404] * 3


def test_overview(auditor):
    r = auditor.get("/overview")
    body = r.json()
    assert r.headers["cache-control"] == "no-store"
    assert body["kill_switch"] == {"state": "OFF", "engaged": False, "changed_at": None}
    assert body["neon"] == {"used_cu_hours": 20.0, "budget_cu_hours": 100.0, "cu_percent": 20.0, "tier": "NORMAL",
                            "tier_thresholds_percent": [75, 85, 95]}
    assert body["eac"] == {"watermark_lag_ms": 5000, "max_lag_ms": 120000, "stale": False,
                           "daily_quota_percent": 12.5}
    assert body["gateway"]["state"] == "HEALTHY" and body["channels"] == {"active": 2, "paused": 1, "total": 3}
    assert body["kv_cache"] == {"status": "HEALTHY", "read_only": True}


@pytest.mark.parametrize("used,tier", [(74.9, "NORMAL"), (75, "THROTTLE"), (85, "SOFT_STOP"), (95, "HARD_STOP"),
                                       (140, "HARD_STOP"), (None, "HARD_STOP"), (-1, "HARD_STOP")])
def test_neon_tiers(auditor, ports, used, tier):
    ports.overview.values["neon_used_cu_hours"] = used
    neon = auditor.get("/overview").json()["neon"]
    assert neon["tier"] == tier
    assert (neon["cu_percent"] is None) == (used is None or used < 0)


def test_unknown_readings_show_the_worst_case(auditor, ports):
    ports.overview.values.update(kill_switch_engaged=None, eac_watermark_lag_ms=None)
    body = auditor.get("/overview").json()
    assert body["kill_switch"]["state"] == "UNKNOWN" and body["kill_switch"]["engaged"] is True
    assert body["eac"]["stale"] is True


@pytest.mark.parametrize("lag,stale", [(120_000, False), (120_001, True)])
def test_eac_stale_boundary(auditor, ports, lag, stale):
    ports.overview.values["eac_watermark_lag_ms"] = lag
    assert auditor.get("/overview").json()["eac"]["stale"] is stale


def test_gates_show_the_enforced_policy(auditor):
    body = auditor.get("/gates").json()
    assert [g["gate"] for g in body["gates"]] == [1, 2, 3, 4]
    assert sum(len(g["layers"]) for g in body["gates"]) == 54
    assert body["rate_limits"] == dict(guard.CEILINGS)
    assert body["safety_guard"] == {"status": "MATCH", "sha256": guard.current_hashes()}
    assert [c["check_id"] for c in body["deliverability"]] == [f"CD-{n:02d}" for n in range(1, 11)]
    assert body["rollout"][0]["wave"] == 5 and body["channels"][0]["paused"] is False


def test_missing_deliverability_result_is_unknown_not_pass(auditor, ports):
    ports.gate_state.checks = ports.gate_state.checks[:3]
    status = [c["status"] for c in auditor.get("/gates").json()["deliverability"]]
    assert status == ["PASS"] * 3 + ["UNKNOWN"] * 7


def test_safety_lock_drift_is_shown(auditor, monkeypatch):
    monkeypatch.setattr(guard, "lock_error", lambda: "SAFETY_LOCK_MISMATCH")
    assert auditor.get("/gates").json()["safety_guard"]["status"] == "SAFETY_LOCK_MISMATCH"


def test_reconciliation_and_limit(auditor, ports):
    body = auditor.get("/reconciliation?limit=7").json()
    assert ports.reconciliation.last_limit == 7
    assert body["queue"][0]["state"] == "RECONCILIATION_REQUIRED" and body["queue"][0]["idempotency_key"] == fakes.KEY
    assert body["policy_decisions"][0]["decision"] == "ALLOW" and body["execution_ledger"][0]["to_state"] == "PENDING"
    assert [auditor.get(f"/reconciliation?limit={n}").status_code for n in (0, 201, "x")] == [422] * 3


def test_approvals_list_all_seven_triggers(auditor):
    body = auditor.get("/approvals").json()
    assert len(body["triggers"]) == 7 and body["tickets"][0]["trigger"] in body["triggers"]


def test_channels(auditor):
    body = auditor.get("/channels").json()
    assert len(body["adapters"]) == 5 and body["channels"][0]["warmup_daily_cap"] == 5
    assert body["warmup_tiers"] == [{"below_age_days": d, "max_sends_per_day": n} for d, n in guard.WARMUP_RAMP]
    assert [t["cooldown_hours"] for t in body["cooldown_tiers"]] == [72, 336, None]


def test_ops(auditor):
    body = auditor.get("/ops").json()
    assert [b["system"] for b in body["backups"]] == ["AMB", "BDB", "HBC"]
    assert body["backups"][0]["restore_drills"][0]["status"] == "OK"
    assert body["suppression"]["version"] == 4 and body["dev_ledger"][0]["kind"] == "PR"
    assert body["a10_inbound"][0]["event_id"] == "evt-1"
