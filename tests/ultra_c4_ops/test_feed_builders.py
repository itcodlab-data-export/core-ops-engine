"""Feeds 2 to 7 as pure builders."""
from __future__ import annotations

from datetime import timedelta

import pytest

from core_os import safety_guard as guard
from core_os.extended_telemetry import gate_and_quota_feeds as g
from core_os.extended_telemetry import strike_ladder as s
from core_os.extended_telemetry import watchdog_and_suppression_feeds as w
from core_os.extended_telemetry.envelope import feed

from .support import HASHES, NOW, REVIEW_TOKEN, ago


# ---------------- strikes ----------------
@pytest.mark.parametrize("strikes,state,level,left", [
    ([], "CLEAR", 0, 0),
    ([ago(hours=1)], "STRIKE_1", 1, 71 * 3600),
    ([ago(hours=72)], "STRIKE_1", 1, 0),
    ([ago(hours=72 + 14 * 24)], "STRIKE_1", 1, 0),
    ([ago(hours=72 + 14 * 24, seconds=1)], "CLEAR", 0, 0),
    ([ago(days=10), ago(hours=1)], "STRIKE_2", 2, 335 * 3600),
    ([ago(hours=1), ago(days=10)], "STRIKE_2", 2, 335 * 3600),      # order does not matter
    ([ago(days=60), ago(hours=1)], "STRIKE_1", 1, 71 * 3600),
    ([ago(days=20), ago(days=16), ago(days=1)], "RETIRED_MANUAL_REVIEW", 3, None)])
def test_ladder(strikes, state, level, left):
    got = s.state(strikes, NOW)
    assert (got["state"], got["strikes"], got["remaining_s"]) == (state, level, left)


def row(*strikes, retired=False):
    return {"account_ref": "acct-1", "channel": "mail", "retired": retired, "strikes": list(strikes)}


def test_regions_split_the_strikes_but_never_look_better_than_the_account():
    got = s.account(row((ago(days=10), "US"), (ago(hours=1), "IN"), (ago(hours=2), None), (ago(hours=3), "x@y")), NOW)
    assert got["state"] == "RETIRED_MANUAL_REVIEW"
    assert [(r["region"], r["state"]) for r in got["regions"]] == [(r, "RETIRED_MANUAL_REVIEW") for r in ("IN", "UNKNOWN", "US")]
    calm = s.account(row((ago(days=10), "US"), (ago(hours=1), "IN")), NOW)
    assert (calm["state"], [(r["region"], r["state"], r["strikes"]) for r in calm["regions"]]) == (
        "STRIKE_2", [("IN", "STRIKE_1", 1), ("US", "STRIKE_1", 1)])


@pytest.mark.parametrize("flag", [True, None, "no"])
def test_an_unclear_retired_flag_counts_as_retired(flag):
    assert s.account(row(retired=flag), NOW)["state"] == "RETIRED_MANUAL_REVIEW"


@pytest.mark.parametrize("bad", [NOW + timedelta(seconds=1), NOW.replace(tzinfo=None)])
def test_impossible_strike_times_are_refused(bad):
    with pytest.raises(ValueError):
        s.state([bad], NOW)


# ---------------- gates and limits ----------------
def run(stage="AUTHORIZE", lane="mail", blocked=None, minutes=0):
    return {"stage": stage, "lane": lane, "blocked": blocked or {}, "at": ago(minutes=minutes)}


def layer(data, layer_id):
    return next(x for gate in data["gates"] for x in gate["layers"] if x["layer_id"] == layer_id)


def test_gate_matrix_counts_only_layers_that_ran():
    data = g.gate_matrix([run(minutes=3), run(blocked={"SH-50": "DAILY_CAP"}, minutes=2), run("DISPATCH", minutes=1),
                          run(blocked={"REGISTRY": "REGISTRY_INVALID"})], 24)
    assert (data["evaluations"], data["registry_errors"], [x["gate"] for x in data["gates"]]) == (3, 1, [1, 2, 3, 4])
    cap, warm, declined = layer(data, "SH-50"), layer(data, "SH-15"), layer(data, "SH-01")
    assert (cap["passed"], cap["blocked"], cap["last_result"], cap["last_reason"]) == (2, 1, "PASS", None)
    assert (warm["passed"], warm["last_evaluated_at"]) == (1, ago(minutes=1))
    assert (declined["passed"], declined["last_result"]) == (0, None)
    assert sum(len(x["layers"]) for x in data["gates"]) == len(guard.LAYERS) == 54


def test_last_block_and_social_lane():
    data = g.gate_matrix([run(lane="social", minutes=1), run(lane="social", blocked={"SH-01": "DECLINED_LAYER"})], 24)
    assert (layer(data, "SH-01")["last_result"], layer(data, "SH-01")["last_reason"]) == ("BLOCK", "DECLINED_LAYER")


@pytest.mark.parametrize("runs,error", [([run(minutes=0), run(minutes=5)], ValueError), ([run("LATER")], KeyError)])
def test_unusable_evaluations_are_refused(runs, error):
    with pytest.raises(error):
        g.gate_matrix(runs, 24)


def test_ten_deliverability_checks_always():
    off = g.deliverability(None)
    assert (off["connected"], off["code"], len(off["checks"])) == (False, "NOT_CONNECTED", 10)
    on = g.deliverability({"CD-01": {"name": "SPF", "passed": True, "checked_at": NOW}, "CD-02": {"name": "DKIM", "passed": "yes", "checked_at": NOW}})
    assert [c["result"] for c in on["checks"]] == ["PASS", "FAIL"] + ["UNKNOWN"] * 8


def use(channel="mail", **counts):
    return {"account_ref": "acct-1", "channel": channel, "hourly": 0, "daily": 0, "weekly": 0, "pending": 0, **counts}


def test_rate_limits_for_both_lanes():
    mail, social = g.rate_limits([use(hourly=10, daily=20, weekly=30, pending=300), use("x", daily=15, weekly=15)])["accounts"]
    assert [(w["window"], w["ceiling"], w["percent"], w["at_limit"]) for w in mail["windows"]] == [
        ("hourly", 10, 100.0, True), ("daily", 40, 50.0, False), ("weekly", 200, 15.0, False), ("pending", 300, 100.0, True)]
    assert [(w["ceiling"], w["at_limit"]) for w in social["windows"]] == [(3, False), (15, True), (100, False), (300, False)]
    assert g.rate_limits([use(hourly=11, daily=11, weekly=11)])["accounts"][0]["windows"][0]["percent"] == 110.0


@pytest.mark.parametrize("bad", [use(hourly=-1), use(hourly=5), use(hourly=True, daily=1, weekly=1), use(pending=1.5), use(pending=None)])
def test_impossible_counts_are_refused(bad):
    with pytest.raises(ValueError):
        g.rate_limits([bad])


# ---------------- watchdog ----------------
def dog(**changes):
    base = {"state": "HEALTHY", "reason": None, "heartbeat_at": ago(seconds=30), "probes": {"GATEWAY_ALIVE": (True, 5.0), "TAILSCALE_UP": (True, 2.0)}}
    return w.watchdog({**base, **changes}, NOW)


@pytest.mark.parametrize("change,state", [
    ({}, "HEALTHY"), ({"heartbeat_at": ago(seconds=600)}, "HEALTHY"), ({"heartbeat_at": ago(seconds=601)}, "UNKNOWN"),
    ({"heartbeat_at": None}, "UNKNOWN"), ({"heartbeat_at": ago(seconds=-1)}, "UNKNOWN"), ({"probes": {}}, "UNKNOWN"),
    ({"probes": {"GATEWAY_ALIVE": (True, 1.0), "TAILSCALE_UP": (False, None)}}, "UNKNOWN"),
    ({"probes": {"GATEWAY_ALIVE": (True, 1.0), "TAILSCALE_UP": (1, None)}}, "UNKNOWN"),
    ({"state": "GATEWAY_DEGRADED", "reason": "ERROR_RATIO"}, "GATEWAY_DEGRADED"), ({"state": "FINE"}, "UNKNOWN")])
def test_watchdog(change, state):
    got = dog(**change)
    assert got["state"] == state and got["degraded"] is (state == "GATEWAY_DEGRADED") and len(got["probes"]) == 2


# ---------------- suppression ----------------
def entry(n, **changes):
    return {"row_id": n, "suppression_version": n, "contact_key": HASHES[n], "reason": "OPT_OUT", "source": "mail", "created_at": NOW, **changes}


def test_suppression_pages_and_masks():
    page = w.suppression([entry(5), entry(4), entry(3)], 2, scope="global", version=5, total=5)
    assert [e["suppression_version"] for e in page["entries"]] == [5, 4] and w.decode_cursor(page["next_cursor"]) == (4, 4)
    assert HASHES[5] not in str(page) and page["entries"][0]["contact_ref"] == w.mask(HASHES[5])
    assert w.suppression([entry(5)], 2, scope="tenant", tenant_ref="tenant-1")["next_cursor"] is None


@pytest.mark.parametrize("text", ["someone@example.test", "+91 98765 43210", "9876543210", "a b", "", "x" * 65])
def test_free_text_that_could_name_a_person_is_hidden(text):
    page = w.suppression([entry(1, reason=text, source=text)], 1, scope="global")
    assert (page["entries"][0]["reason"], page["entries"][0]["source"]) == ("HIDDEN", "HIDDEN")


@pytest.mark.parametrize("rows,scope,tenant", [([entry(1), entry(2)], "global", None), ([entry(1), entry(1)], "global", None),
                                               ([], "all", None), ([], "tenant", None), ([], "global", "tenant-1"), ([], "tenant", "a@b.test")])
def test_suppression_refuses_bad_order_and_scope(rows, scope, tenant):
    with pytest.raises(ValueError):
        w.suppression(rows, 5, scope=scope, tenant_ref=tenant)


@pytest.mark.parametrize("cursor", ["", "!!", "MQ", "é", w.encode_cursor(1, 2) + "x", "MTsx"])
def test_bad_cursors(cursor):
    with pytest.raises(ValueError):
        w.decode_cursor(cursor)


# ---------------- review links ----------------
@pytest.mark.parametrize("host", ["127.0.0.1", "100.64.0.0", "100.100.10.5", "100.127.255.255"])
def test_links_on_private_addresses(host):
    link = w.review_link("t-1", REVIEW_TOKEN, host, 8443, NOW)
    assert link == {"ticket_id": "t-1", "url": f"http://{host}:8443/review/t-1#token={REVIEW_TOKEN}", "expires_at": NOW + timedelta(minutes=10)}


@pytest.mark.parametrize("host", ["8.8.8.8", "0.0.0.0", "100.63.255.255", "100.128.0.0", "10.0.0.1", "192.168.0.1", "172.16.0.1", "169.254.0.1",
                                  "127.0.0.2", "::1", "::ffff:100.64.0.1", "localhost", "review.example.test", "100.64.0.1.example.test",
                                  "", " 100.64.0.1", "0100.64.0.1", "1681915905", None, 5])
def test_every_other_host_is_refused(host):
    with pytest.raises(w.PublicBindForbiddenError):
        w.review_link("t-1", REVIEW_TOKEN, host, 8443, NOW)


@pytest.mark.parametrize("ticket,token,port", [("../x", REVIEW_TOKEN, 80), ("t-1", "short", 80), ("t-1", REVIEW_TOKEN + "&a", 80),
                                               ("t-1", REVIEW_TOKEN, 0), ("t-1", REVIEW_TOKEN, 65536), ("t-1", REVIEW_TOKEN, True)])
def test_link_inputs(ticket, token, port):
    with pytest.raises(ValueError):
        w.review_link(ticket, token, "127.0.0.1", port, NOW)


# ---------------- envelope ----------------
@pytest.mark.parametrize("source,build,code", [(None, str, "NOT_CONNECTED"), (lambda: 1 / 0, str, "SOURCE_FAILED"),
                                               (lambda: "x", int, "SOURCE_DATA_INVALID"), (lambda: "7", int, None)])
def test_envelope_codes(source, build, code):
    got = feed(source, build, NOW)
    assert got == {"connected": code is None, "code": code, "generated_at": NOW, "data": 7 if code is None else None}
