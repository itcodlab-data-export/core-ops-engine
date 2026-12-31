"""ML warehouse: salted hashes, PII-free builders, streaming JSONL with the MlPiiLeakError guard.
Leak fixtures are built at run time so this file itself holds no PII-shaped text."""
from __future__ import annotations

import io
import json
from datetime import date, datetime, timezone

import pytest

from core_os.ml_warehouse.anonymizer import (Anonymizer, MlConfigError, MlPiiLeakError, delay_bucket,
                                             deliverability_snapshot, human_feedback, outreach_outcome)
from core_os.ml_warehouse.jsonl_exporter import assert_pii_free, export_jsonl

SALT = "s" * 16 + "unit-test-salt-only-0123"
AT = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)
CONTACT = "lee@example.org"


@pytest.fixture()
def an():
    return Anonymizer(SALT)


def outcome(an, **over):
    kw = dict(contact=CONTACT, angle_id="ang-1", pool="US_UK", industry_tag="bakery", department_track="owner",
              signal_category="slow_page_speed", outcome="POSITIVE", sent_at=AT, reply_delay_s=5)
    kw.update(over)
    return outreach_outcome(an, **kw)


@pytest.mark.parametrize("env", [{}, {"ML_HASH_SALT": ""}, {"ML_HASH_SALT": "short"}])
def test_missing_or_short_salt_fails_closed(env):
    with pytest.raises(MlConfigError):
        Anonymizer.from_env(env)


def test_hash_is_salted_stable_and_normalised(an):
    h = an.entity_hash("contact", CONTACT)
    assert len(h) == 64 and h == an.entity_hash("contact", "  LEE@example.org ")
    assert h != Anonymizer(SALT + "x").entity_hash("contact", CONTACT)
    assert h != an.entity_hash("reviewer", CONTACT)
    assert SALT not in repr(an)
    with pytest.raises(ValueError):
        an.entity_hash("contact", " ")


def test_outreach_outcome_has_no_raw_identity(an):
    rec = outcome(an)
    assert CONTACT not in json.dumps(rec) and rec["sent_week"] == "2026-W53" and rec["reply_delay_bucket"] == "lt_1h"
    assert_pii_free("ml_outreach_outcomes", rec)


@pytest.mark.parametrize("seconds,bucket", [(None, "none"), (5, "lt_1h"), (3599, "lt_1h"), (3600, "lt_1d"),
                                            (86400, "lt_7d"), (7 * 86400, "gte_7d")])
def test_delay_buckets(seconds, bucket):
    assert delay_bucket(seconds) == bucket


def test_deliverability_and_feedback_builders(an):
    snap = deliverability_snapshot(an, sender="asha@mail.example.com", day=date(2026, 12, 30), country="UK",
                                   inbox_rate=97.5, spam_rate=0.1, bounce_rate=1.2, placement_checks=12)
    fb = human_feedback(an, contact=CONTACT, reviewer="ops-reviewer-1", label="WRONG_BOT", reason_code="ooo_missed",
                        at=AT)
    assert_pii_free("ml_deliverability_snapshots", snap)
    assert_pii_free("ml_human_feedback", fb)
    assert snap["day"] == "2026-12-30" and fb["week"] == "2026-W53"


@pytest.mark.parametrize("over", [{"outcome": "LOVED"}, {"angle_id": ""}, {"pool": None}, {"industry_tag": "x" * 65}])
def test_builder_rejects_bad_codes(an, over):
    with pytest.raises(ValueError):
        outcome(an, **over)


@pytest.mark.parametrize("rate", [-1, 101, "97", True])
def test_rates_must_be_percentages(an, rate):
    with pytest.raises(ValueError):
        deliverability_snapshot(an, sender="s", day=date(2026, 1, 1), country="US", inbox_rate=rate, spam_rate=0,
                                bounce_rate=0, placement_checks=1)


def test_export_streams_jsonl(an):
    buf = io.StringIO()
    report = export_jsonl("ml_outreach_outcomes", (outcome(an, angle_id=f"a{i}") for i in range(3)), buf)
    lines = buf.getvalue().splitlines()
    assert report.rows == 3 and len(lines) == 3 and json.loads(lines[2])["angle_id"] == "a2"


def _leaks():
    at, dot = "@", "."
    return [
        ("industry_tag", "lee" + at + "example" + dot + "org", "email"),
        ("industry_tag", "+91 98" + "765 43210", "phone"),
        ("industry_tag", "(212) 555" + "-0142 x", "phone"),
        ("angle_id", "see " + "https" + "://example.org", "url"),
        ("angle_id", "gh" + "p_" + "A" * 24, "secret"),
        ("angle_id", "Bear" + "er abcdefghijklmnop", "secret"),
        ("industry_tag", "line one\nline two", "raw_text"),
        ("industry_tag", "x " * 40, "raw_text"),
        ("signal_category", 98765 * 100000, "phone"),
    ]


@pytest.mark.parametrize("field,value,rule", _leaks())
def test_pii_leak_guard_blocks_and_names_rule_only(an, field, value, rule):
    rec = outcome(an)
    rec[field] = value
    buf = io.StringIO()
    with pytest.raises(MlPiiLeakError) as exc:
        export_jsonl("ml_outreach_outcomes", [outcome(an), rec], buf)
    assert str(exc.value) == f"ml_outreach_outcomes.{field}: {rule}"
    assert str(value) not in str(exc.value)
    assert len(buf.getvalue().splitlines()) == 1  # nothing after the leak was written


@pytest.mark.parametrize("mutate,msg", [
    (lambda r: r.update(body="hello"), "field not allowed"),
    (lambda r: r.update(email="x"), "field not allowed"),
    (lambda r: r.pop("outcome"), "field missing"),
    (lambda r: r.update(entity_hash="lee"), "64-hex"),
    (lambda r: r.update(angle_id=["a", "b"]), "flat scalar"),
])
def test_schema_is_strict(an, mutate, msg):
    rec = outcome(an)
    mutate(rec)
    with pytest.raises(MlPiiLeakError, match=msg):
        assert_pii_free("ml_outreach_outcomes", rec)


def test_unknown_table_refused(an):
    with pytest.raises(MlPiiLeakError, match="unknown table"):
        export_jsonl("ml_raw_emails", [outcome(an)], io.StringIO())


def test_iso_dates_and_weeks_are_not_phone_numbers(an):
    snap = deliverability_snapshot(an, sender="s", day=date(2026, 12, 30), country="IN", inbox_rate=100,
                                   spam_rate=0, bounce_rate=0, placement_checks=2026123010 // 10**9)
    assert_pii_free("ml_deliverability_snapshots", snap)
