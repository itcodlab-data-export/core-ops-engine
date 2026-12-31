"""The wired feeds on real PostgreSQL, checked against the strict contract and against the shield."""
from __future__ import annotations

import pytest

from core_os import inbound, shield
from core_os.dashboard_contracts.extended_schemas_live import FEEDS, validate
from core_os.dashboard_contracts.parity_checker import check
from core_os.extended_telemetry import pg_source
from core_os.extended_telemetry.feeds import TelemetryFeeds
from core_os.extended_telemetry.watchdog_and_suppression_feeds import PublicBindForbiddenError
from core_os.mbc import get_job
from tests.helpers import make_job, seed_account, seed_sends

from .support import HASHES, NOW, REVIEW_TOKEN, ago, sql
from .test_yaml_validator import channel


def everything(f: TelemetryFeeds) -> dict:
    return {"channelValidation": f.channel_validation(), "strikes": f.strikes(), "gateMatrix": f.gate_matrix(), "rateLimits": f.rate_limits(),
            "watchdog": f.watchdog(), "suppression": f.suppression(), "reviewLink": f.review_link("t-1", "control:admin")}


def wired(db, tmp_path, **changes) -> TelemetryFeeds:
    options = dict(channels_dir=tmp_path, deliverability=lambda: {"CD-01": {"name": "SPF", "passed": True, "checked_at": NOW}},
                   watchdog_reading=lambda: {"state": "HEALTHY", "reason": None, "heartbeat_at": ago(seconds=5),
                                             "probes": {"GATEWAY_ALIVE": (True, 1.5), "TAILSCALE_UP": (True, 1.0)}},
                   issue_review_token=lambda t, a: REVIEW_TOKEN, review_bind=("100.64.0.9", 8443), clock=lambda: NOW)
    return TelemetryFeeds(db, **{**options, **changes})


def challenge(db, n, jurisdiction, age):
    make_job(db, n, jurisdiction=jurisdiction)
    sql(db, "INSERT INTO account_events (account_id, branch, platform, job_id, kind, occurred_at) "
            "VALUES ('acct-1','mail-b1','mail',%s,'CHALLENGE', now() - %s::interval)", f"job-{n}", age)


def test_all_seven_keep_the_contract_connected_and_not(db, tmp_path):
    channel(tmp_path)
    challenge(db, 1, "US", "1 hour")
    seed_sends(db, 3, age="2 hours")
    with db.session() as conn:
        shield.audit(conn, get_job(db, "job-1"), shield.ShieldResult("AUTHORIZE", {"SH-50": "DAILY_CAP"}))
        inbound.suppress(conn, HASHES[0], "OPT_OUT", "mail")
    on, off = everything(wired(db, tmp_path)), everything(TelemetryFeeds(clock=lambda: NOW))
    assert {e["connected"] for e in on.values()} == {True}
    assert {(e["connected"], e["code"], e["data"]) for e in off.values()} == {(False, "NOT_CONNECTED", None)}
    for name in FEEDS:
        validate(name, on[name])
        validate(name, off[name])
    report = check({"connected": on, "not connected": off})
    assert [p["name"] for p in report["parts"] if p["name"].startswith("extended") and p["status"] != "OK"] == []


def test_strikes_carry_the_region_of_the_job(db):
    challenge(db, 1, "US", "10 days")
    challenge(db, 2, "IN", "1 hour")
    row = TelemetryFeeds(db).strikes()["data"]["accounts"][0]
    assert (row["state"], [(r["region"], r["strikes"]) for r in row["regions"]]) == ("STRIKE_2", [("IN", 1), ("US", 1)])


def test_limits_equal_what_the_shield_enforces(db):
    job_id = make_job(db)
    for age, kinds in (("5 minutes", ("ACCEPTED",)), ("5 hours", ("REPLIED",)), ("6 days", ("REJECTED",)), ("20 days", ("ACCEPTED",)), ("30 days", ())):
        seed_sends(db, 2, age=age, kinds=kinds)
    with db.session() as conn:
        ctx = shield.load_context(conn, get_job(db, job_id), shield.AUTHORIZE)
    used = {w["window"]: w["used"] for w in TelemetryFeeds(db).rate_limits()["data"]["accounts"][0]["windows"]}
    assert used == {"hourly": ctx.sent_1h, "daily": ctx.sent_24h, "weekly": ctx.sent_7d, "pending": ctx.pending}


@pytest.mark.parametrize("name", ["strikes", "rate_limits"])
def test_account_pages(db, name):
    for n in range(5):
        seed_account(db, f"acct-{n}")
    after, seen = "", []
    while after is not None:
        data = getattr(TelemetryFeeds(db), name)(after, 2)["data"]
        seen += [a["account_ref"] for a in data["accounts"]]
        after = data["next_cursor"]
    assert seen == [f"acct-{n}" for n in range(5)]


def test_suppression_pages_survive_new_entries(db):
    def add(keys):
        with db.session() as conn:
            for k in keys:
                inbound.suppress(conn, k, "OPT_OUT", "mail")
    add(HASHES[:5])
    f = TelemetryFeeds(db)
    page = f.suppression(limit=2)["data"]
    add(HASHES[5:7])
    seen, cursor = [e["suppression_version"] for e in page["entries"]], page["next_cursor"]
    while cursor:
        page = f.suppression(cursor, 2)["data"]
        seen += [e["suppression_version"] for e in page["entries"]]
        cursor = page["next_cursor"]
    assert seen == [5, 4, 3, 2, 1]


def test_tenant_suppression_has_its_own_source(db):
    assert TelemetryFeeds(db).suppression(tenant_ref="tenant-1")["code"] == "NOT_CONNECTED"
    rows = [{"row_id": n, "suppression_version": n, "contact_key": HASHES[n], "reason": "OPT_OUT", "source": "mail", "created_at": NOW} for n in (3, 2, 1)]
    data = TelemetryFeeds(tenant_rows=lambda t, before, n: rows[:n]).suppression(limit=2, tenant_ref="tenant-1")["data"]
    assert (data["scope"], len(data["entries"]), data["next_cursor"] is None) == ("tenant", 2, False)


def test_broken_sources_break_only_their_own_feed(db, tmp_path):
    f = wired(db, tmp_path, watchdog_reading=lambda: 1 / 0, deliverability=lambda: 1 / 0, issue_review_token=lambda t, a: 1 / 0)
    assert (f.watchdog()["code"], f.review_link("t-1", "a")["code"]) == ("SOURCE_FAILED", "SOURCE_FAILED")
    assert f.gate_matrix()["connected"] and f.gate_matrix()["data"]["deliverability"]["code"] == "SOURCE_FAILED"
    assert wired(db, tmp_path / "nowhere").channel_validation()["code"] == "SOURCE_FAILED"


def test_too_many_evaluations_are_not_reported_as_fewer(db, monkeypatch):
    monkeypatch.setattr(pg_source, "MAX_RUNS", 1)
    make_job(db)
    with db.session() as conn:
        for _ in range(2):
            shield.audit(conn, get_job(db, "job-1"), shield.ShieldResult("AUTHORIZE", {}))
    assert TelemetryFeeds(db).gate_matrix()["code"] == "SOURCE_FAILED"


def test_a_public_review_address_raises_before_a_token_is_made():
    asked = []
    f = TelemetryFeeds(issue_review_token=lambda t, a: asked.append(t) or REVIEW_TOKEN, review_bind=("8.8.8.8", 80))
    with pytest.raises(PublicBindForbiddenError):
        f.review_link("t-1", "a")
    assert asked == []
