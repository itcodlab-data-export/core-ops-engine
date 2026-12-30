"""Strict runtime environment validator (CORE-015).

Fail closed: every check returns a failure name or nothing; any failure, or any exception
inside a check, rejects the run. Failure names never carry a value (no token, key or path).

Checks
- timezone: explicit and locked (Asia/Kolkata by default), an IANA zone or an ISO offset
  such as +05:30. Empty, "local" or "localtime" is rejected.
- tls: certificate verification stays ON. verify=False / 0 / "false" is rejected, and so are
  the environment switches that turn verification off for common HTTP stacks.
- isolation: shared state may only hold keys namespaced to this account ("<account_id>:...").
- redaction: every log handler that a record from the logger reaches has a RedactingFilter.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any, Callable, Iterable, Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ...secret_broker import RedactingFilter
from .errors import EnvironmentValidationError

LOCKED_TIMEZONE = "Asia/Kolkata"
_ISO_OFFSET = re.compile(r"^[+-](?:0\d|1[0-4]):[0-5]\d$")
_TZ_EQUIVALENT = {"Asia/Kolkata": {"+05:30"}}  # IST never shifts (no DST)
_IMPLICIT_TZ = {"", "local", "localtime", "system", "default"}
_FALSE_WORDS = {"", "0", "false", "no", "off", "none"}
# Environment switches that silently disable TLS verification.
_TLS_OFF_ENV = {
    "PYTHONHTTPSVERIFY": {"0"},
    "NODE_TLS_REJECT_UNAUTHORIZED": {"0"},
    "GIT_SSL_NO_VERIFY": {"1", "true", "yes"},
    "CURL_CA_BUNDLE": {""},
    "REQUESTS_CA_BUNDLE": {""},
}


def timezone_ok(tz: Any, locked: str | None = LOCKED_TIMEZONE) -> bool:
    if not isinstance(tz, str) or tz.strip().lower() in _IMPLICIT_TZ:
        return False
    if locked is not None and tz != locked and tz not in _TZ_EQUIVALENT.get(locked, set()):
        return False
    if _ISO_OFFSET.match(tz):
        return True
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError):
        return False
    return True


def tls_verify_ok(verify: Any) -> bool:
    """True, or a CA bundle path (non-empty string). Anything else turns TLS checks off."""
    if verify is True:
        return True
    return isinstance(verify, str) and verify.strip().lower() not in _FALSE_WORDS


def tls_env_failures(env: Mapping[str, str]) -> list[str]:
    return [f"tls_env:{name}" for name, bad in _TLS_OFF_ENV.items()
            if name in env and env[name].strip().lower() in bad]


def isolation_ok(account_id: str, shared_state: Mapping[str, Any] | Iterable[str]) -> bool:
    if not account_id or ":" in account_id:
        return False
    prefix = f"{account_id}:"
    return all(isinstance(k, str) and k.startswith(prefix) for k in shared_state)


def _reachable_handlers(logger: logging.Logger) -> list[logging.Handler]:
    handlers: list[logging.Handler] = []
    node: logging.Logger | None = logger
    while node is not None:
        handlers.extend(node.handlers)
        node = node.parent if node.propagate else None
    return handlers


def redaction_ok(logger: logging.Logger) -> bool:
    handlers = _reachable_handlers(logger)
    return bool(handlers) and all(any(isinstance(f, RedactingFilter) for f in h.filters) for h in handlers)


def install_redaction(logger: logging.Logger) -> None:
    """Attach one RedactingFilter to every handler the logger reaches (idempotent)."""
    for h in _reachable_handlers(logger):
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())


def _guard(name: str, check: Callable[[], bool]) -> list[str]:
    try:
        return [] if check() is True else [name]
    except Exception:  # fail closed: a crashing check is a failed check
        return [name]


def environment_failures(*, timezone: Any, tls_verify: Any, account_id: str,
                         shared_state: Mapping[str, Any] | Iterable[str], logger: logging.Logger,
                         env: Mapping[str, str] | None = None,
                         locked_timezone: str | None = LOCKED_TIMEZONE) -> list[str]:
    env = os.environ if env is None else env
    failures = _guard("timezone", lambda: timezone_ok(timezone, locked_timezone))
    failures += _guard("tls_verify", lambda: tls_verify_ok(tls_verify))
    try:
        failures += tls_env_failures(env)
    except Exception:
        failures.append("tls_env")
    failures += _guard("isolation", lambda: isolation_ok(account_id, shared_state))
    failures += _guard("redaction", lambda: redaction_ok(logger))
    return failures


def validate_environment(**kwargs: Any) -> None:
    """Raise EnvironmentValidationError unless every check passes."""
    failures = environment_failures(**kwargs)
    if failures:
        raise EnvironmentValidationError(failures)
