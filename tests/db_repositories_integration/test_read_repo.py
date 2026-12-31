"""Read screens against real rows."""
import pytest

from core_os import inbound
from core_os.db_repositories import errors as e
from core_os.db_repositories.refs import encode_cursor, safe_ref
from tests import helpers as h

from .conftest import ADMIN, OPERATOR
from .flows import execute, scalar, unknown_send


def test_empty_database_shows_unknown_not_healthy(a):
    o = a.read.overview()
    assert o["kill_switch_engaged"] is None and o["neon_used_cu_hours"] is None and o["eac_watermark_lag_ms"] is None
    assert o["gateway"]["state"] == "UNKNOWN" and o["kv_cache"] == "UNKNOWN"
    assert o["channels"] == {"active": 0, "paused": 0, "total": 0}
    assert {x["status"] for x in a.read.channels()["adapters"]} == {"UNKNOWN"}
    assert [(x["system"], x["status"]) for x in a.read.ops()["backups"]] == [
        ("AMB", "UNKNOWN"), ("BDB", "UNKNOWN"), ("HBC", "UNKNOWN")]


def test_overview_readings_and_channel_counts(a, system, db):
    h.seed_account(db, "acct-1", "mail-b1")
    h.seed_account(db, "acct-2", "mail-b1", platform="linkedin")
    system.record_reading("NEON", {"used_cu_hours": 81.5, "budget_cu_hours": 100})
    system.record_reading("EAC", {"watermark_lag_ms": 4000, "daily_quota_percent": 3.5})
    system.record_reading("GATEWAY", {"state": "HEALTHY"})
    system.record_reading("KV", {"status": "HEALTHY"})
    a.write.toggle_kill_switch(False, ADMIN, "opening day")
    a.write.pause_or_resume_channel("linkedin", True, OPERATOR, "not in use")
    o = a.read.overview()
    assert (o["neon_used_cu_hours"], o["neon_budget_cu_hours"], o["eac_daily_quota_percent"]) == (81.5, 100, 3.5)
    assert 4000 <= o["eac_watermark_lag_ms"] < 14_000 and o["kill_switch_engaged"] is False
    assert o["gateway"]["state"] == "HEALTHY" and o["gateway"]["last_heartbeat_at"] is not None
    assert o["channels"] == {"active": 1, "paused": 1, "total": 2}


def test_old_readings_become_unknown(a, system, db):
    for name, value in (("NEON", {"used_cu_hours": 1}), ("EAC", {"watermark_lag_ms": 1}),
                        ("GATEWAY", {"state": "HEALTHY"}), ("KV", {"status": "HEALTHY"})):
        system.record_reading(name, value)
    execute(db, "UPDATE control_system_readings SET observed_at = now() - interval '25 hours'")
    o = a.read.overview()
    assert o["neon_used_cu_hours"] is None and o["eac_watermark_lag_ms"] is None
    assert o["gateway"] == {"state": "UNKNOWN", "reason": None, "last_heartbeat_at": None}


def test_lag_grows_with_the_age_of_the_reading(a, system, db):
    system.record_reading("EAC", {"watermark_lag_ms": 1000})
    execute(db, "UPDATE control_system_readings SET observed_at = now() - interval '10 minutes'")
    assert a.read.overview()["eac_watermark_lag_ms"] >= 601_000


def test_gates_and_channels(a, system, db):
    h.seed_account(db)
    execute(db, "UPDATE account_shield_state SET warmup_started_at = now() - interval '3 days'")
    system.record_deliverability("tenant-a", "CD-01", "SPF", True)
    system.record_deliverability("tenant-a", "CD-02", "DKIM", False)
    system.record_adapter_health("mail", "HEALTHY")
    g, c = a.read.gates(), a.read.channels()
    assert [(x["check_id"], x["status"]) for x in g["deliverability"]] == [("CD-01", "PASS"), ("CD-02", "FAIL")]
    assert g["rollout"] == [{"branch": "mail-b1", "platform": "mail", "wave": 50}]
    assert (c["channels"][0]["warmup_day"], c["channels"][0]["warmup_daily_cap"]) == (3, 2)
    assert len(c["adapters"]) == 5 and c["adapters"][0]["status"] == "HEALTHY"


@pytest.mark.parametrize("age,cap", [("1 day", 0), ("8 days", 5), ("30 days", 40), (None, 0)])
def test_warmup_cap_matches_the_shield(a, db, age, cap):
    h.seed_account(db)
    execute(db, "UPDATE account_shield_state SET warmup_started_at = now() - %s::interval", age)
    assert a.read.channels()["channels"][0]["warmup_daily_cap"] == cap


def test_ops(a, system, db):
    for status in ("OK", "FAILED"):
        system.record_backup_run("AMB", "BACKUP", status)
    system.record_backup_run("AMB", "DRILL", "OK")
    execute(db, "INSERT INTO dev_memory_events (kind, ref, status) VALUES ('PR','#11','open')")
    execute(db, "INSERT INTO inbox_deduplication (event_id, source, event_ts) VALUES "
                "('evt-1','website_a10', now()), ('person@mail.test','website_a10', now()), ('x','mail_provider', now())")
    with db.session() as conn:
        inbound.suppress(conn, "h-1", "OPT_OUT", "operator")
    ops = a.read.ops()
    amb = ops["backups"][0]
    assert amb["status"] == "FAILED" and amb["last_backup_at"] is not None and len(amb["restore_drills"]) == 1
    assert ops["dev_ledger"][0]["ref"] == "#11" and ops["suppression"] == {"version": 1, "total": 1}
    assert {x["event_id"] for x in ops["a10_inbound"]} == {"evt-1", safe_ref("person@mail.test")}
    assert "@" not in str(ops["a10_inbound"])


def test_keyset_pages_of_50_cover_everything_once(a, db, eac):
    job, _ = unknown_send(db, eac)
    execute(db, "INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction) "
                "SELECT %s, 'HOLD', 'TEST', 'US' FROM generate_series(1, 120)", job)
    total = scalar(db, "SELECT count(*) FROM policy_decisions")
    seen, cursor, sizes = [], None, []
    while True:
        page = a.read.reconciliation(cursor)
        ids = [d["decision_id"] for d in page["policy_decisions"]]
        sizes.append(len(ids))
        seen += ids
        if len(sizes) == 1:  # rows that arrive while paging neither shift nor repeat a page
            execute(db, "INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction) "
                        "VALUES (%s,'HOLD','LATE','US')", job)
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert sizes == [50, 50, total - 100] and len(set(seen)) == total and seen == sorted(seen, reverse=True)


def test_queue_pages(a, db, eac):
    job, _ = unknown_send(db, eac)
    execute(db, "INSERT INTO mbc_jobs (job_id, branch, account_id, prospect_key, contact_hmac, state) SELECT 'q-' || "
                "lpad(n::text, 3, '0'), 'mail-b1', 'acct-1', 'p', 'h', 'UNKNOWN' FROM generate_series(1, 70) n")
    execute(db, "INSERT INTO idempotency_keys (idempotency_key, job_id, state) SELECT 'ik_' || "
                "encode(sha256(job_id::bytea), 'hex'), job_id, 'UNKNOWN' FROM mbc_jobs WHERE job_id LIKE 'q-%%'")
    first = a.read.reconciliation()
    second = a.read.reconciliation(first["next_cursor"])
    ids = [q["job_id"] for q in first["queue"] + second["queue"]]
    assert len(first["queue"]) == 50 and len(ids) == len(set(ids)) == 71 and second["next_cursor"] is None


@pytest.mark.parametrize("cursor", ["%%%", "e30=", "é", encode_cursor({"d": -1, "l": 1, "q": ""}),
                                    encode_cursor({"d": "1 OR 1=1", "l": 1, "q": ""}),
                                    encode_cursor({"d": True, "l": 1, "q": ""}),
                                    encode_cursor({"d": 2 ** 63, "l": 1, "q": ""}),
                                    encode_cursor({"d": 1, "l": 1, "q": "a\0"})])
def test_bad_cursor_is_refused(a, cursor):
    with pytest.raises(e.ConflictError, match="CURSOR_INVALID"):
        a.read.reconciliation(cursor)


def test_system_repo_refuses_unknown_names(system):
    for call in (lambda: system.record_reading("OTHER", {}), lambda: system.record_reading("KV", {"x": 1}),
                 lambda: system.record_adapter_health("other", "HEALTHY")):
        with pytest.raises(e.ConflictError):
            call()
