from __future__ import annotations

import pytest

from core_os.kv_cache_writer.errors import SensitiveDataError
from core_os.kv_cache_writer.pii_and_secret_scrubber import assert_clean, scan, text_rules

from .samples import AT, DATA, DOT, HOST, LEAKS, MAIL


@pytest.mark.parametrize("rule", LEAKS)
def test_leak_is_caught_as_value_in_a_sentence_and_as_key(rule):
    leak = LEAKS[rule]
    assert rule in text_rules(leak)
    assert rule in {f.rule for f in scan({"a": [{"note": f"see {leak} now"}]})}
    assert rule in {f.rule for f in scan({leak: 1})}


@pytest.mark.parametrize("rule", LEAKS)
def test_error_and_findings_never_show_the_value(rule):
    with pytest.raises(SensitiveDataError) as err:
        assert_clean({"ops": {LEAKS[rule]: LEAKS[rule]}})
    assert LEAKS[rule] not in str(err.value) + repr(err.value) + repr(err.value.findings)


@pytest.mark.parametrize("route", DATA)
def test_real_dashboard_shapes_pass(route):
    assert scan(DATA[route]) == ()


@pytest.mark.parametrize("text", [
    "person" + AT + "example.com", "x" + AT + "mail.example.test", "db.example", "2030-01-02T03:04:05Z",
    "2030-01-02 03:04:05.123456+05:30", "2030-01-02", "12345678-1234-1234-1234-123456789012", "1" * 40, "2" * 64,
    "core_os/safety_guard.py", "contracts/safety_lock.json", "UNKNOWN:RuntimeError", "v9.4.0", "PR #30", "75/85/95",
    "SHIELD:SH-12:CREDENTIAL_IN_PAYLOAD", "token expired", "3 of 10 slots", "0.25", "",
])
def test_harmless_text_passes(text):
    assert text_rules(text) == set()


@pytest.mark.parametrize("text", [
    "98765" + "43210", "+1 (202) 555-" + "0143", "0091-98765-" + "43210", "98.765.432" + ".10",
    "\uff19\uff18\uff17\uff16\uff15\uff14\uff13\uff12\uff11\uff10",  # full-width digits
    "98765\u200b43210",  # zero-width space
])
def test_phone_spellings(text):
    assert "phone" in text_rules(text)


@pytest.mark.parametrize("text", [
    MAIL.replace(AT, "%40"), MAIL.replace(AT, "\uff20"), MAIL.upper(), f"<{MAIL}>", MAIL.replace("mailbox", "mail\u200bbox"),
])
def test_email_spellings(text):
    assert "email" in text_rules(text)


@pytest.mark.parametrize("text", [
    "https://" + HOST + "/a?b=1", HOST.upper(), HOST + ":8443", "example.com" + DOT + "attacker" + DOT + "net",
    "notexample" + DOT + "com", "core_os/" + HOST, "app" + DOT + "py", "\u0909\u0926\u093e" + DOT + "\u092d\u093e\u0930\u0924",
])
def test_host_spellings(text):
    assert "real_domain" in text_rules(text)


@pytest.mark.parametrize("key", [
    "password", "API_KEY", "apiKey".lower(), "access_token", "x-auth-token", "Authorization", "cookie", "database_dsn",
    "email", "contact_email", "phone", "mobile", "private_key",
])
def test_key_name_alone_blocks(key):
    assert "blocked_key" in {f.rule for f in scan({"deep": [{key: None}]})}


@pytest.mark.parametrize("key", ["tokens_used", "phonetic", "secretary_count", "fencing", "key"])
def test_similar_key_names_pass(key):
    assert scan({key: 1}) == ()


@pytest.mark.parametrize(("data", "bad"), [
    ({"n": 9876543210}, True), ({"n": -919876543210}, True), ({"n": 9876543210.0}, True), ({"at_ms": 1893553445000}, False),
    ({"n": 999_999_999}, False), ({"n": 10**15}, False), ({"n": True}, False),
])
def test_phone_stored_as_a_number(data, bad):
    assert bool(scan(data)) is bad


@pytest.mark.parametrize("value", [b"x", {1}, object()])
def test_unknown_types_fail_closed(value):
    assert [f.rule for f in scan({"a": value})] == ["value_type"]


def test_position_is_reported_but_a_leaking_key_is_not():
    found = scan({"ops": [{"note": MAIL}, {MAIL: 1}]})
    assert {f.where for f in found if f.rule == "email"} == {"$.ops[0].note", "$.ops[1].<key 0>"}


def test_endless_nesting_fails_closed():
    loop: list = []
    loop.append(loop)
    assert [f.rule for f in scan(loop)] == ["too_deep"]
