from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core_os.health_reconciler import digest_builder as db
from core_os.health_reconciler import staleness_guard as sg
from core_os.health_reconciler.digest_builder import AlertPiiLeakError, Metrics

NOW = datetime(2026, 12, 31, 2, tzinfo=timezone.utc)
GOOD = Metrics(13.5, 4, 512, 40, 3)


def test_healthy_line():
    assert db.build(GOOD) == "OK | backup 13.5 h | slots 4/4 | DB 512/1000 MB | CU 40% | idle 3 d"


def test_nothing_readable():
    assert db.build(Metrics(None, None, None, None, None)) == (
        "CHECK | backup n/a h | slots n/a/4 | DB n/a/1000 MB | CU n/a% | idle n/a d | ATTENTION backup,slots,db,idle")


@pytest.mark.parametrize("change,problem", [
    ({"backup_age_hours": 48}, []), ({"backup_age_hours": 48.01}, ["backup"]), ({"slots_used": 3}, ["slots"]),
    ({"slots_used": 5}, ["slots"]), ({"db_mb": 749.9}, []), ({"db_mb": 750}, ["db"]), ({"cu_percent": 74.9}, []),
    ({"cu_percent": 75}, ["cu"]), ({"cu_percent": None}, []), ({"cu_percent": float("nan")}, ["cu"]),
    ({"days_since_commit": 44}, []), ({"days_since_commit": 45}, ["idle"]), ({"days_since_commit": -1}, ["idle"]),
    ({"backup_age_hours": float("inf")}, ["backup"]), ({"backup_age_hours": True}, ["backup"]),
    ({"db_mb": "512"}, ["db"])])
def test_limits(change, problem):
    metrics = replace(GOOD, **change)
    assert db.problems(metrics) == problem
    assert db.build(metrics).startswith("CHECK" if problem else "OK")


def test_day_45_keepalive():
    assert "KEEPALIVE_REQUIRED" in db.build(replace(GOOD, days_since_commit=45))
    assert "KEEPALIVE_REQUIRED" not in db.build(replace(GOOD, days_since_commit=44))
    assert db.days_since(NOW - timedelta(days=45), NOW) == 45 and db.days_since(NOW + timedelta(hours=1), NOW) == -1


def test_value_just_past_a_limit_never_reads_as_the_limit():
    assert "backup 48.1 h" in db.build(replace(GOOD, backup_age_hours=48.01))


LEAKS = ["someone@example.com", "+91 98765 43210", "9876543210", "Bearer abc123", "postgresql:" + "//u:p@h/d",
         "https://ntfy.example/topic", "ghp_" + "a" * 36, "k=v", "\u0967\u0968"]


@pytest.mark.parametrize("leak", LEAKS)
def test_anything_but_the_digest_is_blocked(leak):
    line = db.build(GOOD)
    for text in (leak, f"{line} {leak}", f"{line}\n{leak}", f"{leak} {line}", line.replace("512", leak),
                 line.replace("13.5", leak), f"{line} | ATTENTION {leak}"):
        with pytest.raises(AlertPiiLeakError) as caught:
            db.assert_numeric_line(text)
        assert leak not in str(caught.value)


@pytest.mark.parametrize("field", ["backup_age_hours", "slots_used", "db_mb", "cu_percent", "days_since_commit"])
@pytest.mark.parametrize("value", [9876543210, "someone@example.com", object()])
def test_personal_data_in_a_metric_never_reaches_the_line(field, value):
    line = db.build(replace(GOOD, **{field: value}))
    assert str(value) not in line and line.startswith("CHECK")


def pr(**change):
    base = dict(number=8, head_sha="a" * 40, updated_at=NOW - timedelta(days=1), ci_result="success", ci_sha="a" * 40,
                paths=("core_os/x.py", "tests/x/test_x.py", "docs/handoffs/x.md"))
    return sg.PullRequest(**{**base, **change})


def test_fit_pull_request_has_no_flags():
    assert sg.flags(pr(), NOW) == [] and sg.flags(pr(updated_at=NOW - timedelta(days=7)), NOW) == []


@pytest.mark.parametrize("change,flag", [
    ({"updated_at": NOW - timedelta(days=7, seconds=1)}, "STALE"), ({"updated_at": NOW + timedelta(hours=1)}, "BAD_TIMESTAMP"),
    ({"draft": True}, "DRAFT"), ({"paths": ("tests/a.py", "docs/other.md")}, "HANDOFF_MISSING"),
    ({"paths": ("core_os/x.py", "docs/handoffs/x.md")}, "TESTS_MISSING"), ({"ci_result": None}, "CI_NOT_RUN"),
    ({"ci_sha": "b" * 40}, "CI_FOR_OLD_COMMIT"), ({"ci_sha": None}, "CI_FOR_OLD_COMMIT"),
    ({"ci_result": "failure"}, "CI_NOT_GREEN"), ({"ci_result": "pending"}, "CI_NOT_GREEN")])
def test_each_flag(change, flag):
    assert sg.flags(pr(**change), NOW) == [flag]


def test_shift_is_ready_only_when_everything_is():
    good, bad = pr(number=4), pr(number=2, ci_result=None)
    report = sg.shift_report([good, bad], NOW)
    assert list(report) == [2, 4] and not sg.ready(report)
    assert sg.ready(sg.shift_report([good], NOW)) and not sg.ready({})
