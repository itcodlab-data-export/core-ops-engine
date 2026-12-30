"""Zero-PII exporter and guard. Look-alike secrets are joined at run time, so no scanner sees one in this file."""
from __future__ import annotations

import json
import re

import pytest

from core_os import inbound
from core_os.audit_export import PiiLeakError, assert_clean, build_snapshot, kv_entries, mirror_rows, rollup_exporter
from core_os.control_bridge.errors import NotConnected
from core_os.control_bridge.ports import BackupReading, EacReading

from .support import HASHES, NOW, bridge, challenge, dispatch, healthy

AT = "@"
LEAKS = [
    ("EMAIL", "person" + AT + "mail.test"), ("EMAIL", "write to Person.Name+x" + AT + "sub.mail.test now"),
    ("EMAIL", "person\uff20mail.test"), ("EMAIL", "per\u200bson" + AT + "mail.test"), ("EMAIL", "person%40mail.test"),
    ("EMAIL", "person (at) mail (dot) test"), ("PHONE", "+91 98765 43210"), ("PHONE", "9876543210"), ("PHONE", "(020) 7946-0958 12"),
    ("PHONE", "call 98765-43210 today"), ("PHONE", "\u096f\u096e\u096d\u096c\u096b\u096a\u0969\u0968\u0967\u0966"),
    ("BEARER_TOKEN", "Bearer " + "abcdefgh1234"), ("JWT", "ey" + "JhbGciOiJI.eyJzdWIiOiIx"),
    ("PRIVATE_KEY", "-----BEGIN " + "RSA PRIVATE KEY-----"), ("PROVIDER_KEY", "gh" + "p_abcdefgh12345678"),
    ("PROVIDER_KEY", "s" + "k-abcdefgh1234"), ("PROVIDER_KEY", "AK" + "IAABCDEFGHIJKL"), ("PROVIDER_KEY", "EA" + "AGabcdefgh123"),
    ("URL_CREDENTIALS", "postgresql" + "://user:pw" + AT + "db/x"), ("SECRET_ASSIGNMENT", "api_key" + "=abcdef123"),
    ("SECRET_ASSIGNMENT", "ROOT_MASTER_KEY" + "_V1: abcdefgh"), ("HASH_OR_KEY", HASHES[0]), ("HASH_OR_KEY", "ik_" + "a" * 64),
    ("OPAQUE_SECRET", "zQ3" * 14),
]


@pytest.mark.parametrize("rule,text", LEAKS)
@pytest.mark.parametrize("place", [lambda t: t, lambda t: {"a": [1, {"b": t}]}, lambda t: {"note": f"x {t} y"}, lambda t: {t: 1}])
def test_every_leak_stops_the_export_wherever_it_is(rule, text, place):
    with pytest.raises(PiiLeakError) as exc:
        assert_clean(place(text))
    assert text not in str(exc.value) and exc.value.rule == rule


@pytest.mark.parametrize("key", ["email", "contactEmail", "Phone", "access_token", "contact_hmac", "clientSecret", "password", "reviewer"])
def test_forbidden_field_names(key):
    with pytest.raises(PiiLeakError, match="FORBIDDEN_FIELD"):
        assert_clean({"ok": {key: None}})


@pytest.mark.parametrize("value,rule", [(919876543210, "NUMBER_TOO_LONG"), (float("nan"), "NOT_A_NUMBER"), (b"x", "UNSUPPORTED_TYPE"),
                                        (NOW, "UNSUPPORTED_TYPE"), ({1: 2}, "KEY_NOT_TEXT")])
def test_values_that_are_not_plain_figures(value, rule):
    with pytest.raises(PiiLeakError, match=rule):
        assert_clean([value])


def test_deep_nesting_is_refused():
    value = "x"
    for _ in range(20):
        value = [value]
    with pytest.raises(PiiLeakError, match="TOO_DEEP"):
        assert_clean(value)


def test_ordinary_figures_pass():
    assert_clean({"at": "2026-12-31T06:00:00Z", "ist": "2026-12-31T11:30:00.123456+05:30", "note": "from 2026-12-31T06:00:00Z on",
                  "layers": ["SH-12", "CD-01"], "percent": 78.4, "total": 999_999_999, "state": "GATEWAY_DEGRADED", "none": None, "yes": True})


@pytest.fixture()
def full(db):
    dispatch(db, 1)
    challenge(db, "1 hour")
    with db.session() as conn:
        inbound.suppress(conn, HASHES[0], "OPT_OUT", "mail")
        conn.execute("INSERT INTO dev_memory_events (kind, ref, commit_sha, status) VALUES ('PR','#1',%s,'merged')", ("a" * 40,))
    return bridge(db, neon_used_cu_hours=lambda: 80.0, eac_status=lambda: EacReading(5_000_000_000, 2.5), watchdog=healthy,
                  backups=lambda: [BackupReading("AMB", "OK", NOW, (("OK", NOW),))])


def test_snapshot_holds_figures_only(full):
    snap = build_snapshot(full)
    assert list(snap) == ["overview", "gates", "ops"] and {s["authority"] for s in snap.values()} == {"READ_ONLY_NO_AUTH"}
    assert snap["overview"]["neon"] == {"tier": "THROTTLE", "percent": 80.0}
    assert snap["overview"]["eac"]["lag_ms"] == rollup_exporter.MAX_LAG_MS
    assert snap["gates"]["strikes"] == {"clear": 0, "strike_1": 1, "strike_2": 0, "retired_manual_review": 0}
    assert snap["gates"]["rate_limits"]["hourly"] == {"highest_percent": 10.0, "accounts_at_limit": 0}
    assert snap["ops"]["suppression"] == {"total": 1, "version": 1} and snap["ops"]["recent_dev_events"] == {"PR": 1}
    text = json.dumps(snap)
    for hidden in ("acct-1", "job-1", "mail-b1", "p-1", HASHES[0], "a" * 40):
        assert hidden not in text


def test_kv_entries_fit_the_cache_worker(full):
    entries = kv_entries(build_snapshot(full))
    assert [e["key"] for e in entries] == ["ui:overview", "ui:gates", "ui:ops"]
    assert all(isinstance(json.loads(e["value"]), dict) and e["expiration_ttl"] == 900 for e in entries)
    with pytest.raises(ValueError):
        kv_entries({}, ttl_s=59)


def test_mirror_rows_are_flat(full):
    rows = mirror_rows(build_snapshot(full))
    assert {"section": "overview", "metric": "kill_switch", "value": "OFF", "generated_at": "2026-12-31T06:00:00Z"} in rows
    assert all(not isinstance(r["value"], (dict, list)) for r in rows)
    assert not any(isinstance(r["value"], str) and re.match(r"[=+\-@]", r["value"]) for r in rows)  # no sheet formulas


def test_a_leak_in_any_source_stops_the_whole_export(full, monkeypatch):
    monkeypatch.setattr(rollup_exporter, "_ops", lambda b: {"note": "person" + AT + "mail.test"})
    with pytest.raises(PiiLeakError):
        build_snapshot(full)
    dirty = {"overview": {"x": "person" + AT + "mail.test"}, "gates": {}, "ops": {}}
    for export in (kv_entries, mirror_rows):
        with pytest.raises(PiiLeakError):
            export(dirty)


def test_no_database_means_no_snapshot():
    with pytest.raises(NotConnected):
        build_snapshot(bridge())


def test_account_totals_say_when_they_are_incomplete(full, monkeypatch):
    monkeypatch.setattr(rollup_exporter, "MAX_ACCOUNT_PAGES", 0)
    assert build_snapshot(full)["gates"]["all_accounts_counted"] is False
