"""Feeds 1, 5, 6 and 7."""
from __future__ import annotations

from datetime import timedelta

import pytest

from core_os.errors import InboundRejected

from core_os import inbound
from core_os.control_bridge import ExtendedFeeds, PublicBindForbiddenError, feed_channels, review_links
from core_os.control_bridge.errors import InvalidInput
from core_os.control_bridge.feed_suppression import decode_cursor, encode_cursor, mask
from core_os.control_bridge.ports import ProbeReading, TenantSuppressionRow

from .support import HASHES, NOW, REVIEW_TOKEN, FakeApprovals, bridge, healthy


# ---------------- feed 1: channel files ----------------
def make_channel(root, name="email", **files):
    folder = root / name
    folder.mkdir()
    for file in feed_channels.FILES:
        content = files.get(file.split(".")[0], "channel: x\n")
        if content is not None:
            (folder / file).write_bytes(content if isinstance(content, bytes) else content.encode())
    return folder


def validation(tmp_path, validator=None):
    env = ExtendedFeeds(bridge(tmp=tmp_path, channel_validator=validator)).channel_validation()
    return env["data"]["channels"][0]


def test_channel_valid_only_when_the_validator_agrees(tmp_path):
    make_channel(tmp_path)
    assert validation(tmp_path)["status"] == "UNVERIFIED"
    assert validation(tmp_path, lambda p: [])["status"] == "VALID"
    bad = validation(tmp_path, lambda p: ["policy.yaml:limits: limits.daily outside 0..pinned ceiling"])
    assert (bad["status"], bad["problems"]) == ("INVALID", [{"file": "policy.yaml", "key": "limits", "code": "LIMIT_ABOVE_CEILING"}])


@pytest.mark.parametrize("content,code", [(None, "FILE_MISSING"), ("", "FILE_EMPTY"), (b"\xff\xfe\x00", "NOT_UTF8"),
                                          ("a" * (64 * 1024 + 1), "FILE_TOO_LARGE")])
def test_broken_files_are_invalid_before_any_validator(tmp_path, content, code):
    make_channel(tmp_path, connector=content)
    asked = []
    row = validation(tmp_path, lambda p: asked.append(p) or [])
    assert row["problems"] == [{"file": "connector.yaml", "key": None, "code": code}] and not asked


def test_symlinks_bad_names_and_crashing_validators(tmp_path):
    folder = make_channel(tmp_path)
    (folder / "policy.yaml").unlink()
    (folder / "policy.yaml").symlink_to(folder / "connector.yaml")
    assert validation(tmp_path)["problems"][0]["code"] == "SYMLINK_REFUSED"
    (folder / "policy.yaml").unlink()
    (folder / "policy.yaml").write_text("a: 1\n")
    assert validation(tmp_path, lambda p: 1 / 0)["problems"][0]["code"] == "VALIDATOR_FAILED"
    folder.rename(tmp_path / "Bad Name")
    assert validation(tmp_path)["channel"] == "invalid-name"


@pytest.mark.parametrize("text,file,key,code", [
    ("policy.yaml: missing file", "policy.yaml", None, "FILE_MISSING"),
    ("policy.yaml:lane: missing", "policy.yaml", "lane", "KEY_MISSING"),
    ("connector.yaml:proxy: unknown key", "connector.yaml", "proxy", "UNKNOWN_KEY"),
    ("connector.yaml:auth_mode: forbidden capability", "connector.yaml", "auth_mode", "FORBIDDEN_CAPABILITY"),
    ("onboarding.yaml: line 3: tab character", "onboarding.yaml", None, "YAML_UNREADABLE"),
    ("onboarding.yaml:pipeline: mail lane needs the full pipeline", "onboarding.yaml", "pipeline", "PIPELINE_INVALID"),
    ("policy.yaml:enabled: wrong type, want bool", "policy.yaml", "enabled", "WRONG_TYPE"),
    ("/etc/hidden:someone@mail.test: boom", "channel", None, "CONTRACT_INVALID"),
])
def test_diagnostics_are_fixed_codes(text, file, key, code):
    assert feed_channels.to_code(text) == {"file": file, "key": key, "code": code}


def test_no_channels_folder_is_not_connected():
    env = ExtendedFeeds(bridge()).channel_validation()
    assert (env["connected"], env["code"], env["data"]) == (False, "NOT_CONNECTED", None)


# ---------------- feed 5: watchdog ----------------
@pytest.mark.parametrize("change,state,stale", [
    ({}, "HEALTHY", False),
    ({"state": "GATEWAY_DEGRADED", "reason": "PROBE_FAILURES"}, "GATEWAY_DEGRADED", False),
    ({"heartbeat_at": NOW - timedelta(seconds=600)}, "HEALTHY", False),
    ({"heartbeat_at": NOW - timedelta(seconds=601)}, "UNKNOWN", True),
    ({"heartbeat_at": None}, "UNKNOWN", True),
    ({"heartbeat_at": NOW + timedelta(seconds=5)}, "UNKNOWN", True),
    ({"probes": (ProbeReading("GATEWAY_ALIVE", True, 1.0),)}, "UNKNOWN", False),
    ({"probes": (ProbeReading("GATEWAY_ALIVE", True, 1.0), ProbeReading("TAILSCALE_UP", False, None))}, "UNKNOWN", False),
    ({"state": "SOMETHING_NEW"}, "UNKNOWN", False),
])
def test_watchdog_is_healthy_only_with_fresh_proof(change, state, stale):
    data = ExtendedFeeds(bridge(watchdog=lambda: healthy(**change))).watchdog()["data"]
    assert (data["state"], data["heartbeat_stale"]) == (state, stale)
    assert [p["name"] for p in data["probes"]] == ["GATEWAY_ALIVE", "TAILSCALE_UP"]
    assert data["degraded"] is (state == "GATEWAY_DEGRADED")


@pytest.mark.parametrize("port,code", [(None, "NOT_CONNECTED"), (lambda: 1 / 0, "PORT_FAILED"),
                                       (lambda: None, "PORT_DATA_INVALID"), (lambda: {"state": "HEALTHY"}, "PORT_DATA_INVALID"),
                                       (lambda: healthy(heartbeat_at=NOW.replace(tzinfo=None)), "PORT_DATA_INVALID")])
def test_watchdog_unavailable(port, code):
    env = ExtendedFeeds(bridge(watchdog=port)).watchdog()
    assert (env["connected"], env["code"], env["data"]) == (False, code, None)


# ---------------- feed 6: suppression ----------------
def add(db, keys, reason="OPT_OUT", source="mail"):
    with db.session() as conn:
        for key in keys:
            inbound.suppress(conn, key, reason, source)


def test_suppression_pages_newest_first_even_while_new_entries_arrive(db):
    add(db, HASHES[:5])
    feeds = ExtendedFeeds(bridge(db))
    first = feeds.suppression(limit=2)["data"]
    assert (first["suppression_version"], first["total"]) == (5, 5)
    add(db, HASHES[5:7])
    versions, cursor = [e["suppression_version"] for e in first["entries"]], first["next_cursor"]
    while cursor:
        page = feeds.suppression(cursor=cursor, limit=2)["data"]
        versions += [e["suppression_version"] for e in page["entries"]]
        cursor = page["next_cursor"]
    assert versions == [5, 4, 3, 2, 1]
    assert feeds.suppression()["data"]["suppression_version"] == 7


def test_suppression_never_shows_the_stored_key_or_odd_labels(db):
    raw = "someone@mail.test"
    with pytest.raises(InboundRejected):  # the write path refuses a non-opaque reference ...
        add(db, [raw])
    with db.session() as conn:  # ... so a row like this can only be legacy data: the feed still hides it
        conn.execute("INSERT INTO global_suppression (contact_hmac, reason, source, suppression_version) "
                     "VALUES (%s,%s,%s,1)", (raw, "asked by " + raw, "+91 98765 43210"))
    env = ExtendedFeeds(bridge(db)).suppression()
    entry = env["data"]["entries"][0]
    assert entry["contact_ref"] == mask(raw) and (entry["reason"], entry["source"]) == ("HIDDEN", "HIDDEN")
    assert "mail.test" not in str(env) and "98765" not in str(env)


def test_cursor_round_trip_and_refusals():
    assert decode_cursor(encode_cursor(12, 7)) == (12, 7) and decode_cursor(None) is None
    for bad in ("", "!!", "MQ", "é", encode_cursor(1, 2) + "x", "MS4yOyBEUk9Q"):
        with pytest.raises(InvalidInput):
            decode_cursor(bad)


def test_tenant_scope_needs_its_own_port(db):
    assert ExtendedFeeds(bridge(db)).suppression("tenant", "tenant-1")["code"] == "NOT_CONNECTED"
    asked = []

    def port(tenant, before, limit):
        asked.append((tenant, before, limit))
        return [TenantSuppressionRow(n, n, HASHES[n], "OPT_OUT", "mail", NOW) for n in (3, 2, 1)][:limit]
    data = ExtendedFeeds(bridge(db, tenant_suppression=port)).suppression("tenant", "tenant-1", limit=2)["data"]
    assert (data["scope"], data["total"], len(data["entries"])) == ("tenant", None, 2)
    assert asked == [("tenant-1", None, 3)] and decode_cursor(data["next_cursor"]) == (2, 2)


@pytest.mark.parametrize("scope,tenant", [("tenant", None), ("global", "tenant-1"), ("tenant", "a@b.test"), ("other", "t")])
def test_suppression_scope_is_strict(db, scope, tenant):
    with pytest.raises(InvalidInput):
        ExtendedFeeds(bridge(db)).suppression(scope, tenant)


# ---------------- feed 7: review links ----------------
@pytest.mark.parametrize("host", ["127.0.0.1", "100.64.0.0", "100.64.0.1", "100.100.10.5", "100.127.255.255"])
def test_review_link_on_private_addresses(host):
    port = FakeApprovals()
    env = ExtendedFeeds(bridge(approvals=port, review_bind=(host, 8443))).review_link("t-1", "control:admin")
    assert env["data"]["url"] == f"http://{host}:8443/review/t-1#token={REVIEW_TOKEN}"
    assert env["data"]["expires_at"] - NOW == timedelta(minutes=10) and port.issued == 1


@pytest.mark.parametrize("host", [
    "0.0.0.0", "8.8.8.8", "100.63.255.255", "100.128.0.0", "10.0.0.5", "192.168.1.2", "172.16.0.1", "169.254.1.1",
    "127.0.0.2", "::1", "::ffff:100.64.0.1", "localhost", "review.example.test", "100.64.0.1.example.test", "",
    " 100.64.0.1", "100.64.0.1 ", "0100.64.0.1", "100.64.1", "1681915905", None])
def test_review_link_refuses_every_other_host_and_issues_no_token(host):
    port = FakeApprovals()
    with pytest.raises(PublicBindForbiddenError):
        ExtendedFeeds(bridge(approvals=port, review_bind=(host, 8443))).review_link("t-1", "control:admin")
    assert port.issued == 0


@pytest.mark.parametrize("args", [("t-1", REVIEW_TOKEN, ("127.0.0.1", 0)), ("t-1", REVIEW_TOKEN, ("127.0.0.1", 65536)),
                                  ("t-1", REVIEW_TOKEN, ("127.0.0.1", True)), ("t-1", REVIEW_TOKEN, ("127.0.0.1", "80")),
                                  ("../x", REVIEW_TOKEN, ("127.0.0.1", 80)), ("t-1", "short", ("127.0.0.1", 80)),
                                  ("t-1", REVIEW_TOKEN + "&x=1", ("127.0.0.1", 80))])
def test_review_link_input_checks(args):
    with pytest.raises(InvalidInput):
        review_links.build(*args, NOW)


def test_review_link_is_not_printed_and_needs_wiring():
    assert REVIEW_TOKEN not in repr(review_links.build("t-1", REVIEW_TOKEN, ("127.0.0.1", 80), NOW))
    for ports in ({}, {"approvals": FakeApprovals()}, {"review_bind": ("127.0.0.1", 80)}):
        assert ExtendedFeeds(bridge(**ports)).review_link("t-1", "control:admin")["code"] == "NOT_CONNECTED"
