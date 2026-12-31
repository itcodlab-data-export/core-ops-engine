"""Strict feed contracts and the parity checker."""
from __future__ import annotations

import copy
import json

import pytest
from pydantic import ValidationError, create_model

from core_os.dashboard_contracts import extended_schemas as schemas
from core_os.dashboard_contracts import parity_checker as parity
from core_os.dashboard_contracts.extended_schemas_live import FEEDS, validate
from core_os.dashboard_contracts.shapes import diff, shape_of
from core_os.extended_telemetry.feeds import TelemetryFeeds

from .support import NOW

OFF = {"connected": False, "code": "NOT_CONNECTED", "generated_at": NOW, "data": None}
DOG = {"state": "UNKNOWN", "degraded": False, "reason": None, "heartbeat_at": None, "heartbeat_age_s": None, "heartbeat_stale": True, "probes": []}
ON = {"connected": True, "code": None, "generated_at": NOW, "data": DOG}


@pytest.mark.parametrize("name", list(FEEDS))
def test_not_connected_is_a_full_answer_for_every_feed(name):
    assert validate(name, OFF).data is None


@pytest.mark.parametrize("name", list(FEEDS))
@pytest.mark.parametrize("change", [{"connected": True}, {"code": None}, {"data": {}}, {"generated_at": NOW.replace(tzinfo=None)},
                                    {"extra": 1}, {"connected": "false"}])
def test_half_answers_are_refused(name, change):
    with pytest.raises(ValidationError):
        validate(name, {**OFF, **change})


@pytest.mark.parametrize("change", [{"state": "FINE"}, {"degraded": 0}, {"heartbeat_age_s": -1}, {"heartbeat_age_s": "5"}, {"probes": None}, {"new": 1}])
def test_wrong_fields_are_refused(change):
    validate("watchdog", ON)
    with pytest.raises(ValidationError):
        validate("watchdog", {**ON, "data": {**DOG, **change}})


@pytest.mark.parametrize("status,frozen,problems,ok", [
    ("VALID", False, 0, True), ("INVALID", True, 1, True), ("UNVERIFIED", True, 0, True),
    ("VALID", True, 0, False), ("INVALID", False, 1, False), ("INVALID", True, 0, False), ("UNVERIFIED", False, 0, False)])
def test_a_channel_cannot_be_broken_and_not_frozen(status, frozen, problems, ok):
    row = {"channel": "email", "status": status, "frozen": frozen, "problems": [{"file": "policy.yaml", "key": None, "code": "FILE_MISSING"}] * problems}
    if ok:
        schemas.ChannelFiles.model_validate(row)
    else:
        with pytest.raises(ValidationError):
            schemas.ChannelFiles.model_validate(row)


@pytest.mark.parametrize("url", ["https://100.64.0.1:80/review/x", "http://" + ".".join("8" * 4) + ":80/review/x", "http://review.example.test:80/review/x"])
def test_review_link_contract_refuses_public_addresses(url):
    with pytest.raises(ValidationError):
        validate("reviewLink", {**OFF, "connected": True, "code": None, "data": {"ticket_id": "t-1", "url": url, "expires_at": NOW}})


# ---------------- parity ----------------
PINNED = json.loads(parity.PINNED.read_text())


def test_the_pinned_bridge_contract_matches_apart_from_declared_additions():
    assert parity.against(PINNED) == [] and set(PINNED) == set(FEEDS)
    ours = parity.contract_shapes()
    undeclared = [p for n in ours for p in diff(ours[n], PINNED[n], n)]
    assert undeclared == ["channelValidation.data.channels[].frozen: only here", "strikes.data.accounts[].regions: only here"]


DATA = ("data", "optional", "object")


@pytest.mark.parametrize("feed,path,change,text", [
    ("watchdog", (*DATA, "heartbeat_age_s"), None, "watchdog.data.heartbeat_age_s: only here"),
    ("watchdog", (*DATA, "uptime"), "number", "watchdog.data.uptime: only there"),
    ("watchdog", (*DATA, "reason"), "string", "watchdog.data.reason: optional here, string there"),
    ("watchdog", (*DATA, "degraded"), "string", "watchdog.data.degraded: boolean here, string there"),
    ("watchdog", (*DATA, "state"), {"enum": ["HEALTHY", "UNKNOWN"]}, "watchdog.data.state: different values GATEWAY_DEGRADED"),
    ("suppression", (*DATA, "entries"), {"map": "string"}, "suppression.data.entries: list here, map there"),
    ("strikes", (*DATA, "next_cursor"), None, "strikes.data.next_cursor: only here")])
def test_every_kind_of_drift_is_named(tmp_path, feed, path, change, text):
    theirs = copy.deepcopy(PINNED)
    node = theirs[feed]["object"]
    for step in path[:-1]:
        node = node[step]
    if change is None:
        del node[path[-1]]
    else:
        node[path[-1]] = change
    assert parity.against(theirs) == [text]
    file = tmp_path / "expected.json"
    file.write_text(json.dumps({"extended": theirs}))
    report = parity.check({}, ops_cli=file)
    assert report["result"] == "FAIL" and text in str(report["parts"])


def test_missing_feed_and_unreadable_files(tmp_path):
    assert parity.against({k: v for k, v in PINNED.items() if k != "strikes"}) == ["strikes: missing on the other side"]
    bad = tmp_path / "x.json"
    bad.write_text("{")
    assert parity.check({}, pinned=bad)["result"] == parity.check({}, pinned=tmp_path / "none")["result"] == "FAIL"


def test_live_models_are_compared(tmp_path):
    drifted = {**FEEDS, "watchdog": create_model("Watchdog", state=(str, ...))}
    problems = next(p for p in parity.check({}, models=drifted)["parts"] if p["name"] == "control_bridge models")["problems"]
    assert "watchdog.data: only here" in problems and "watchdog.state: only there" in problems


def test_answers_that_leave_the_contract_are_named_without_values():
    off = {n: OFF for n in FEEDS}
    assert parity.answers(off) == []
    broken = {**off, "watchdog": {**ON, "data": {**DOG, "state": "hidden value"}}}
    del broken["strikes"]
    problems = parity.answers(broken)
    assert problems[0] == "strikes: no answer to check" and problems[1].startswith("watchdog.data.state") and "hidden" not in str(problems)


def test_dashboard_routes_and_verdicts(tmp_path):
    proxy = tmp_path / "proxy.ts"
    proxy.write_text('["GET", /overview/]')
    assert len(parity.dashboard_routes(proxy)) == len(parity.ROUTES)
    proxy.write_text("extended " + " ".join(parity.ROUTES))
    assert parity.dashboard_routes(proxy) == []
    f = TelemetryFeeds(clock=lambda: NOW)
    payloads = {"off": {"channelValidation": f.channel_validation(), "strikes": f.strikes(), "gateMatrix": f.gate_matrix(), "rateLimits": f.rate_limits(),
                        "watchdog": f.watchdog(), "suppression": f.suppression(), "reviewLink": f.review_link("t-1", "a")}}
    cli = tmp_path / "expected.json"
    cli.write_text(json.dumps({"extended": PINNED}))
    assert parity.check(payloads, models=FEEDS, ops_cli=cli, dashboard=proxy)["result"] == "PASS"
    assert parity.check(payloads, models=FEEDS, ops_cli=tmp_path / "none", dashboard=proxy)["result"] == "INCOMPLETE"


def test_shape_refuses_what_it_cannot_describe():
    with pytest.raises(ValueError):
        shape_of(create_model("X", a=(int | str, ...)))
