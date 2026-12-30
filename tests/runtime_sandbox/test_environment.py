"""CORE-015: strict runtime environment validator (timezone, TLS, isolation, redaction)."""
from __future__ import annotations

import io
import logging

import pytest

from core_os.runtime.sandbox import (EnvironmentValidationError, environment_failures, install_redaction,
                                     isolation_ok, redaction_ok, timezone_ok, tls_env_failures, tls_verify_ok,
                                     validate_environment)
from core_os.secret_broker import RedactingFilter


@pytest.fixture()
def safe_logger():
    log = logging.getLogger("test.runtime_sandbox.env")
    handler = logging.StreamHandler(io.StringIO())
    handler.addFilter(RedactingFilter())
    log.addHandler(handler)
    log.propagate = False
    yield log
    log.removeHandler(handler)


def _ok_kwargs(logger):
    install_redaction(logger)  # also covers any capture handler the test runner attached
    return dict(timezone="Asia/Kolkata", tls_verify=True, account_id="acct-1",
                shared_state={"acct-1:cookies": 1, "acct-1:cursor": 2}, logger=logger, env={})


@pytest.mark.parametrize("tz", ["Asia/Kolkata", "+05:30"])
def test_locked_timezone_accepted(tz):
    assert timezone_ok(tz)


@pytest.mark.parametrize("tz", ["UTC", "Europe/London", "+00:00", "", "local", "localtime", None, 5.5])
def test_other_or_implicit_timezone_rejected_under_lock(tz):
    assert not timezone_ok(tz)


@pytest.mark.parametrize("tz,ok", [("Europe/London", True), ("+05:30", True), ("-14:00", True),
                                   ("+25:00", False), ("Mars/Phobos", False), ("localtime", False)])
def test_explicit_timezone_without_lock(tz, ok):
    assert timezone_ok(tz, locked=None) is ok


@pytest.mark.parametrize("verify", [True, "/etc/ssl/certs/ca-bundle.crt"])
def test_tls_verification_on_accepted(verify):
    assert tls_verify_ok(verify)


@pytest.mark.parametrize("verify", [False, None, 0, 1, "", "false", "0", "off", "None"])
def test_tls_verification_off_rejected(verify):
    assert not tls_verify_ok(verify)


@pytest.mark.parametrize("name,value", [("PYTHONHTTPSVERIFY", "0"), ("NODE_TLS_REJECT_UNAUTHORIZED", "0"),
                                        ("GIT_SSL_NO_VERIFY", "true"), ("CURL_CA_BUNDLE", ""),
                                        ("REQUESTS_CA_BUNDLE", "")])
def test_env_switches_that_disable_tls_are_rejected(name, value):
    assert tls_env_failures({name: value}) == [f"tls_env:{name}"]


def test_safe_tls_env_passes():
    assert tls_env_failures({"PYTHONHTTPSVERIFY": "1", "NODE_TLS_REJECT_UNAUTHORIZED": "1",
                             "REQUESTS_CA_BUNDLE": "/etc/ssl/certs/ca.pem"}) == []


def test_isolation_only_accepts_own_namespace():
    assert isolation_ok("acct-1", {"acct-1:a": 1, "acct-1:b": 2})
    assert isolation_ok("acct-1", {})
    assert not isolation_ok("acct-1", {"acct-1:a": 1, "acct-2:a": 1})
    assert not isolation_ok("acct-1", {"acct-10:a": 1})
    assert not isolation_ok("acct-1", {"global_cache": 1})
    assert not isolation_ok("", {})
    assert not isolation_ok("acct:1", {})


def test_redaction_must_cover_every_reachable_handler():
    parent = logging.getLogger("test.runtime_sandbox.red")
    child = logging.getLogger("test.runtime_sandbox.red.child")
    parent.propagate = False
    h1, h2 = logging.StreamHandler(io.StringIO()), logging.StreamHandler(io.StringIO())
    parent.addHandler(h1)
    child.addHandler(h2)
    try:
        assert not redaction_ok(child)
        h2.addFilter(RedactingFilter())
        assert not redaction_ok(child)  # parent's handler still unfiltered
        install_redaction(child)
        install_redaction(child)  # idempotent
        assert redaction_ok(child)
        assert sum(isinstance(f, RedactingFilter) for f in h1.filters) == 1
    finally:
        parent.removeHandler(h1)
        child.removeHandler(h2)


def test_logger_with_no_handlers_fails_redaction():
    log = logging.getLogger("test.runtime_sandbox.nohandlers")
    log.propagate = False
    assert not redaction_ok(log)


def test_valid_environment_passes(safe_logger):
    assert environment_failures(**_ok_kwargs(safe_logger)) == []
    validate_environment(**_ok_kwargs(safe_logger))


def test_every_failure_is_reported_without_values(safe_logger):
    bad = dict(_ok_kwargs(safe_logger), timezone="Mars/Phobos", tls_verify=False,
               shared_state={"acct-2:secret-cookie-value": 1}, env={"PYTHONHTTPSVERIFY": "0"})
    with pytest.raises(EnvironmentValidationError) as exc:
        validate_environment(**bad)
    assert exc.value.failures == ["timezone", "tls_verify", "tls_env:PYTHONHTTPSVERIFY", "isolation"]
    assert "Mars" not in str(exc.value) and "secret-cookie-value" not in str(exc.value)


def test_crashing_check_fails_closed(safe_logger):
    kwargs = dict(_ok_kwargs(safe_logger), shared_state=object())  # not iterable -> TypeError inside
    assert environment_failures(**kwargs) == ["isolation"]


def test_unfiltered_logger_blocks(safe_logger):
    raw = logging.getLogger("test.runtime_sandbox.raw")
    raw.propagate = False
    handler = logging.StreamHandler(io.StringIO())
    raw.addHandler(handler)
    try:
        assert environment_failures(**dict(_ok_kwargs(safe_logger), logger=raw)) == ["redaction"]
    finally:
        raw.removeHandler(handler)
