"""CORE-016: fail-closed pre-launch self-audit."""
from __future__ import annotations

import os

import pytest

from core_os.runtime.reaper import BLOCK, PASS, AuditFailedError, require_pass, run_self_audit

KEYS = ["CORE_OS_DSN", "EAC_URL"]


def _env():
    return {"CORE_OS_DSN": "value-" + os.urandom(12).hex(), "EAC_URL": "value-" + os.urandom(12).hex()}


def _kwargs(tmp_path, **over):
    base = dict(tls_verify=True, timezone="Asia/Kolkata", required_env_keys=KEYS,
                egress_check=lambda: True, env=_env(), tmp_dir=str(tmp_path))
    base.update(over)
    return base


def test_all_checks_pass(tmp_path):
    report = require_pass(**_kwargs(tmp_path))
    assert report.verdict == PASS and report.failed == ()
    assert report.passed == ("tls", "timezone", "env_keys", "tmp_writable", "egress")
    assert list(tmp_path.iterdir()) == []  # probe file cleaned up


@pytest.mark.parametrize("over,failed", [
    ({"tls_verify": False}, ["tls"]),
    ({"env": {**_env(), "PYTHONHTTPSVERIFY": "0"}}, ["tls"]),
    ({"timezone": "UTC"}, ["timezone"]),
    ({"timezone": None}, ["timezone"]),
    ({"env": {**_env(), "TZ": "UTC"}}, ["timezone"]),
    ({"env": {"EAC_URL": "x"}}, ["env_key:CORE_OS_DSN"]),
    ({"env": {"CORE_OS_DSN": "  ", "EAC_URL": ""}}, ["env_key:CORE_OS_DSN", "env_key:EAC_URL"]),
    ({"egress_check": lambda: False}, ["egress"]),
    ({"egress_check": lambda: "ok"}, ["egress"]),  # truthy is not enough: exactly True
    ({"egress_check": None}, ["egress"]),
])
def test_any_single_failure_blocks(tmp_path, over, failed):
    report = run_self_audit(**_kwargs(tmp_path, **over))
    assert report.verdict == BLOCK and list(report.failed) == failed
    with pytest.raises(AuditFailedError) as exc:
        require_pass(**_kwargs(tmp_path, **over))
    assert exc.value.failed == failed


def test_tz_env_matching_lock_passes(tmp_path):
    assert run_self_audit(**_kwargs(tmp_path, env={**_env(), "TZ": "Asia/Kolkata"})).verdict == PASS


def test_crashing_egress_check_blocks(tmp_path):
    def egress():
        raise TimeoutError("no route")

    assert list(run_self_audit(**_kwargs(tmp_path, egress_check=egress)).failed) == ["egress"]


def test_unwritable_tmp_blocks(tmp_path):
    report = run_self_audit(**_kwargs(tmp_path, tmp_dir=str(tmp_path / "missing")))
    assert report.verdict == BLOCK and list(report.failed) == ["tmp_writable"]


def test_report_and_error_never_contain_env_values(tmp_path):
    env = _env()
    env["EAC_URL"] = ""
    report = run_self_audit(**_kwargs(tmp_path, env=env, tls_verify=False))
    with pytest.raises(AuditFailedError) as exc:
        require_pass(**_kwargs(tmp_path, env=env, tls_verify=False))
    text = repr(report) + str(exc.value)
    assert env["CORE_OS_DSN"] not in text
    assert "env_key:EAC_URL" in text and "tls" in text


def test_every_check_runs_even_after_a_failure(tmp_path):
    report = run_self_audit(**_kwargs(tmp_path, tls_verify=False, timezone="UTC", env={},
                                      egress_check=lambda: False, tmp_dir=str(tmp_path / "missing")))
    assert list(report.failed) == ["tls", "timezone", "env_key:CORE_OS_DSN", "env_key:EAC_URL",
                                   "tmp_writable", "egress"]
    assert report.passed == ()
