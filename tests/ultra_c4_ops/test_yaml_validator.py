"""Feed 1: parser, contract rules and the freeze."""
from __future__ import annotations

import pytest

from core_os.extended_telemetry import yaml_validator as y
from core_os.extended_telemetry.yaml_subset import YamlError, loads

MAIL = {
    "policy.yaml": """# comment
contract_version: 1
channel: email
lane: mail
enabled: true
official_api_only: true
requires_hitl: true
allowed_actions: [send_owned_mailbox, process_unsubscribe]
limits:
  hourly: 10
  daily: 40
  weekly: 200
jurisdictions: [US, IN]
""",
    "connector.yaml": """contract_version: 1
channel: email
auth_mode: admin_api
providers: [google_workspace]
api_base_env: CHANNEL_API_BASE
secret_refs:
  - CHANNEL_CLIENT_ID
  - CHANNEL_CLIENT_REF
scopes: [mail.send]
timeout_s: 20
browser_automation: false
""",
    "onboarding.yaml": """contract_version: 1
channel: email
pipeline: [INIT, DNS_DELIVERABILITY_CHECK, HITL_OAUTH_APPROVAL, SECRET_BROKER_VAULT, WARMUP_14D_ENROLLED]
approval: human_owner
warmup_profile: shield_ramp_14d
"""}


def channel(tmp_path, name="email", **changes):
    folder = tmp_path / name
    folder.mkdir()
    for file, text in MAIL.items():
        for old, new in changes.get(file.split(".")[0], ()):
            assert old in text
            text = text.replace(old, new)
        (folder / file).write_text(text, encoding="utf-8")
    return folder


def test_good_channel_is_valid_and_not_frozen(tmp_path):
    assert y.validate_channel(channel(tmp_path)) == {"channel": "email", "status": "VALID", "frozen": False, "problems": []}


@pytest.mark.parametrize("file,old,new,key,code", [
    ("policy", "daily: 40", "daily: 41", "limits", "LIMIT_ABOVE_CEILING"),
    ("policy", "hourly: 10", "hourly: -1", "limits", "LIMITS_INVALID"),
    ("policy", "weekly: 200", "weekly: 20", "limits", "LIMITS_INVALID"),
    ("policy", "  hourly: 10\n", "", "limits", "LIMITS_INVALID"),
    ("policy", "official_api_only: true", "official_api_only: false", "official_api_only", "VALUE_NOT_ALLOWED"),
    ("policy", "requires_hitl: true", "requires_hitl: 1", "requires_hitl", "WRONG_TYPE"),
    ("policy", "enabled: true\n", "", "enabled", "KEY_MISSING"),
    ("policy", "contract_version: 1", "contract_version: true", "contract_version", "WRONG_TYPE"),
    ("policy", "[US, IN]", "[US, MARS]", "jurisdictions", "JURISDICTION_UNSUPPORTED"),
    ("policy", "[US, IN]", "[US, US]", "jurisdictions", "JURISDICTION_UNSUPPORTED"),
    ("policy", "[send_owned_mailbox, process_unsubscribe]", "[publish_owned_post]", "allowed_actions", "VALUE_NOT_ALLOWED"),
    ("policy", "channel: email", "channel: other", "channel", "CHANNEL_NAME_MISMATCH"),
    ("connector", "auth_mode: admin_api", "auth_mode: password", "auth_mode", "VALUE_NOT_ALLOWED"),
    ("connector", "api_base_env: CHANNEL_API_BASE", "api_base_env: https://x.test", "api_base_env", "VALUE_NOT_ALLOWED"),
    ("connector", "timeout_s: 20", "timeout_s: 61", "timeout_s", "VALUE_NOT_ALLOWED"),
    ("connector", "browser_automation: false", "browser_automation: true", "browser_automation", "VALUE_NOT_ALLOWED"),
    ("connector", "scopes: [mail.send]", "scopes: []", "scopes", "VALUE_NOT_ALLOWED"),
    ("onboarding", "INIT, DNS_DELIVERABILITY_CHECK", "DNS_DELIVERABILITY_CHECK, INIT", "pipeline", "PIPELINE_INVALID"),
    ("onboarding", "DNS_DELIVERABILITY_CHECK, ", "", "pipeline", "PIPELINE_INVALID"),
    ("onboarding", "human_owner", "auto", "approval", "VALUE_NOT_ALLOWED"),
    ("onboarding", "shield_ramp_14d", "none", "warmup_profile", "VALUE_NOT_ALLOWED")])
def test_every_broken_rule_freezes_the_channel(tmp_path, file, old, new, key, code):
    row = y.validate_channel(channel(tmp_path, **{file: [(old, new)]}))
    assert (row["status"], row["frozen"]) == ("INVALID", True)
    assert {"file": f"{file}.yaml", "key": key, "code": code} in row["problems"]


def test_lane_of_the_wrong_type_does_not_crash(tmp_path):
    row = y.validate_channel(channel(tmp_path, policy=[("lane: mail", "lane: [mail]")]))
    assert {"file": "policy.yaml", "key": "lane", "code": "WRONG_TYPE"} in row["problems"]


@pytest.mark.parametrize("line", ["stealth_mode: true", "note: use a residential line", "x: [selenium]"])
def test_forbidden_capabilities_and_unknown_keys_are_not_repeated(tmp_path, line):
    row = y.validate_channel(channel(tmp_path, connector=[("timeout_s: 20", "timeout_s: 20\n" + line)]))
    assert {p["code"] for p in row["problems"]} == {"FORBIDDEN_CAPABILITY", "UNKNOWN_KEY"}
    assert line.split(":")[0] not in str(row) and "residential" not in str(row)


def test_missing_link_large_and_bad_names(tmp_path):
    folder = channel(tmp_path)
    (folder / "policy.yaml").unlink()
    assert y.validate_channel(folder)["problems"][0]["code"] == "FILE_MISSING"
    (folder / "policy.yaml").symlink_to(folder / "connector.yaml")
    assert y.validate_channel(folder)["problems"][0]["code"] == "SYMLINK_REFUSED"
    (folder / "policy.yaml").unlink()
    (folder / "policy.yaml").write_text("a: 1\n" * 20_000)
    assert y.validate_channel(folder)["problems"][0]["code"] == "FILE_TOO_LARGE"
    odd = folder.rename(tmp_path / "Bad name")
    row = y.validate_channel(odd)
    assert row["channel"] == "invalid-name" and row["frozen"] and "Bad name" not in str(row)


@pytest.mark.parametrize("enforcer,code", [(lambda p: ["no"], "REFUSED_BY_LOADER"), (lambda p: 1 / 0, "VALIDATOR_FAILED"), (lambda p: [], None)])
def test_the_loader_can_only_make_it_stricter(tmp_path, enforcer, code):
    row = y.validate_channel(channel(tmp_path), enforcer)
    assert ([p["code"] for p in row["problems"]], row["frozen"]) == ([code] if code else [], code is not None)


@pytest.mark.parametrize("text", [
    "", "# only a comment", "a", "a:1", "a:", "a: 1\na: 2", "\ta: 1", " a: 1", "a: &x 1", "a: *x", "a: !t 1", "a: {b: 1}", "a: |", "a: null",
    "a: [1", "a: [[1]]", 'a: ["x"]', "a: b: c", "a: 'x", "a: 1\n  b: 2", "a:\n  - 1\n  b: 2", "a:\n  b: 1\n   c: 2", "a:\n  b:\n    c: 1",
    "a:\n  - x: 1", "a:\n  b: 1\n  b: 2", "---\na: 1", "a: 1\n...", "- a", "a: \x01", "a: '\\x41'"])
def test_parser_refuses(text):
    with pytest.raises(YamlError):
        loads(text.encode())


def test_parser_reads_the_subset_and_names_only_the_line():
    assert loads(b"a: 1 # note\nb: 'x y'\nc:\n  - p\n  - 2\nd:\n  e: [q, true]\n") == {
        "a": 1, "b": "x y", "c": ["p", 2], "d": {"e": ["q", True]}}
    with pytest.raises(YamlError) as exc:
        loads(b"a: 1\nsecret: {x: 1}\n")
    assert str(exc.value) == "line 2"
    with pytest.raises(YamlError):
        loads(b"\xff\xfe")
