"""Feeds 2, 3 and 4 on real PostgreSQL."""
from __future__ import annotations

from datetime import timedelta

import pytest

from core_os import safety_guard as guard
from core_os import shield
from core_os.control_bridge import ExtendedFeeds, feed_accounts
from core_os.control_bridge.errors import InvalidInput
from core_os.control_bridge.ports import CheckReading
from core_os.mbc import get_job
from tests.helpers import make_job, seed_account, seed_sends

from .support import NOW, bridge, challenge, dispatch


def strikes(db):
    return ExtendedFeeds(bridge(db)).strike_ladder()["data"]["accounts"][0]


@pytest.mark.parametrize("ages,state,level,left_h", [
    ((), "CLEAR", 0, 0),
    (("1 hour",), "STRIKE_1", 1, 71),
    (("80 hours",), "STRIKE_1", 1, 0),                       # rested, but a new strike would still climb
    (("10 days", "1 hour"), "STRIKE_2", 2, 335),
    (("40 days",), "CLEAR", 0, 0),                           # rest and the 14 days after it are over
    (("60 days", "1 hour"), "STRIKE_1", 1, 71),              # the old strike no longer counts
])
def test_strike_ladder(db, ages, state, level, left_h):
    seed_account(db)
    challenge(db, *ages)
    row = strikes(db)
    assert (row["state"], row["strikes"]) == (state, level)
    assert left_h * 3600 - 60 <= row["remaining_s"] <= left_h * 3600


def test_third_strike_retires_and_has_no_timer(db):
    seed_account(db)
    challenge(db, "20 days", "16 days", "1 day")
    row = strikes(db)
    assert (row["state"], row["cooldown_until"], row["remaining_s"]) == ("RETIRED_MANUAL_REVIEW", None, None)


def test_retired_account_stays_retired_without_events(db):
    seed_account(db, status="RETIRED")
    assert strikes(db)["state"] == "RETIRED_MANUAL_REVIEW"


def test_ladder_boundaries_match_the_shield():
    first = NOW - timedelta(hours=guard.CEILINGS["strike_1_hours"])
    level, until = shield.cooldown_after([first])
    at_end = feed_accounts.ladder([first], False, until)
    assert (level, at_end["remaining_s"], at_end["state"]) == (1, 0, "STRIKE_1")
    last = until + timedelta(days=guard.CEILINGS["strike_window_days"])
    assert feed_accounts.ladder([first], False, last)["state"] == "STRIKE_1"
    assert feed_accounts.ladder([first], False, last + timedelta(seconds=1))["state"] == "CLEAR"


def test_rate_limit_use_and_caps(db):
    seed_account(db)
    seed_account(db, "acct-2", "social-b1", "x")
    seed_sends(db, 10, age="10 minutes", kinds=("ACCEPTED",))
    seed_sends(db, 10, age="3 hours")
    seed_sends(db, 10, age="3 days")
    rows = {r["account_ref"]: {w["window"]: w for w in r["windows"]} for r in
            ExtendedFeeds(bridge(db)).rate_limits()["data"]["accounts"]}
    mail = rows["acct-1"]
    assert {k: (w["used"], w["ceiling"], w["percent"], w["at_limit"]) for k, w in mail.items()} == {
        "hourly": (10, 10, 100.0, True), "daily": (20, 40, 50.0, False), "weekly": (30, 200, 15.0, False),
        "pending": (10, 300, 3.3, False)}
    assert {k: (w["used"], w["ceiling"]) for k, w in rows["acct-2"].items()} == {
        "hourly": (0, 3), "daily": (0, 15), "weekly": (0, 100), "pending": (0, 300)}


def test_rate_limit_counts_equal_what_the_shield_enforces(db):
    job_id = make_job(db)
    for age, kinds in (("5 minutes", ("ACCEPTED",)), ("5 hours", ("ACCEPTED", "REPLIED")), ("6 days", ("REJECTED",)),
                       ("20 days", ("ACCEPTED",)), ("30 days", ("ACCEPTED",))):
        seed_sends(db, 2, age=age, kinds=kinds)
    with db.session() as conn:
        ctx = shield.load_context(conn, get_job(db, job_id), shield.AUTHORIZE)
    used = {w["window"]: w["used"] for w in ExtendedFeeds(bridge(db)).rate_limits()["data"]["accounts"][0]["windows"]}
    assert used == {"hourly": ctx.sent_1h, "daily": ctx.sent_24h, "weekly": ctx.sent_7d, "pending": ctx.pending}


@pytest.mark.parametrize("feed", ["strike_ladder", "rate_limits"])
def test_account_paging_shows_everyone_once(db, feed):
    for n in range(5):
        seed_account(db, f"acct-{n}")
    read, after, seen = getattr(ExtendedFeeds(bridge(db)), feed), "", []
    while after is not None:
        data = read(after, 2)["data"]
        seen += [a["account_ref"] for a in data["accounts"]]
        after = data["next_cursor"]
    assert seen == [f"acct-{n}" for n in range(5)]


def layers(data):
    return {x["layer_id"]: x for g in data["gates"] for x in g["layers"]}


def test_gate_matrix_counts_real_evaluations(db):
    dispatch(db, 1)  # one AUTHORIZE and one DISPATCH run, both pass
    make_job(db, 2, account="acct-1")
    with db.session() as conn:
        shield.audit(conn, get_job(db, "job-2"), shield.ShieldResult("AUTHORIZE", {"SH-50": "HOURLY_CAP"}))
    data = ExtendedFeeds(bridge(db)).gate_matrix()["data"]
    rows = layers(data)
    assert data["evaluations"] == 3 and len(rows) == 54
    assert [g["gate"] for g in data["gates"]] == [1, 2, 3, 4]
    cap = rows["SH-50"]
    assert (cap["passed"], cap["blocked"], cap["last_result"], cap["last_reason"]) == (2, 1, "BLOCK", "HOURLY_CAP")
    assert (rows["SH-52"]["passed"], rows["SH-52"]["last_result"]) == (3, "PASS")
    assert rows["SH-15"]["passed"] == 1           # gate 2 runs at dispatch only
    assert rows["SH-01"]["last_result"] is None   # declined layers never run for mail


def test_gate_matrix_recovers_after_a_block_and_respects_the_window(db):
    make_job(db, 1)
    job = get_job(db, "job-1")
    with db.session() as conn:
        shield.audit(conn, job, shield.ShieldResult("AUTHORIZE", {"SH-50": "DAILY_CAP"}))
        shield.audit(conn, job, shield.ShieldResult("AUTHORIZE", {}))
        conn.execute("INSERT INTO shield_evaluations (job_id, stage, verdict, blocked_json, evaluated_at) VALUES "
                     "('job-1','AUTHORIZE','BLOCK','{\"SH-52\": \"NEEDS_HUMAN_VERIFY\"}', now() - interval '3 days')")
    feeds = ExtendedFeeds(bridge(db))
    day, week = layers(feeds.gate_matrix(24)["data"]), layers(feeds.gate_matrix(24 * 7)["data"])
    assert (day["SH-50"]["blocked"], day["SH-50"]["last_result"], day["SH-50"]["last_reason"]) == (1, "PASS", None)
    assert (day["SH-52"]["blocked"], week["SH-52"]["blocked"]) == (0, 1)


def test_gate_matrix_social_and_registry_errors(db):
    make_job(db, 1, platform="x", channel="api", branch="social-b1")
    job = get_job(db, "job-1")
    with db.session() as conn:
        shield.audit(conn, job, shield.ShieldResult("AUTHORIZE", {"SH-01": "DECLINED_LAYER"}))
        shield.audit(conn, job, shield.ShieldResult("AUTHORIZE", {"REGISTRY": "REGISTRY_INVALID"}))
    data = ExtendedFeeds(bridge(db)).gate_matrix()["data"]
    assert (data["registry_errors"], data["evaluations"]) == (1, 1)
    assert layers(data)["SH-01"]["last_result"] == "BLOCK"


def test_deliverability_lists_ten_and_marks_gaps(db):
    empty = ExtendedFeeds(bridge(db)).gate_matrix()["data"]["deliverability"]
    assert (empty["connected"], empty["code"], {c["result"] for c in empty["checks"]}) == (False, "NOT_CONNECTED", {"UNKNOWN"})
    got = ExtendedFeeds(bridge(db, deliverability=lambda: [
        CheckReading("CD-01", "SPF", True, NOW), CheckReading("CD-02", "DKIM", False, NOW)])).gate_matrix()
    assert [c["result"] for c in got["data"]["deliverability"]["checks"]] == ["PASS", "FAIL"] + ["UNKNOWN"] * 8


@pytest.mark.parametrize("call", [lambda f: f.strike_ladder(limit=0), lambda f: f.rate_limits(limit=201),
                                  lambda f: f.gate_matrix(0), lambda f: f.gate_matrix(721), lambda f: f.strike_ladder(limit=True)])
def test_bad_limits_are_refused(call):
    with pytest.raises(InvalidInput):
        call(ExtendedFeeds(bridge()))
