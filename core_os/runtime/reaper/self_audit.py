"""Fail-closed pre-launch runtime self-audit (CORE-016).

Runs before any task is launched. Every check must pass; one failure, or one check that
raises, makes the verdict BLOCK. The report names checks and env key names only, never a
value, so it is safe to log.

Checks: tls (verification ON, no env switch turning it off), timezone (locked, and TZ in the
environment, when set, agrees), env_keys (every required key present and non-empty),
tmp_writable (write, read back and delete a probe in the temp dir), egress (the injected
health callback returns exactly True).
"""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from ...errors import CoreOSError
from ..sandbox.environment import LOCKED_TIMEZONE, timezone_ok, tls_env_failures, tls_verify_ok

PASS, BLOCK = "PASS", "BLOCK"
_PROBE = b"core-os-self-audit"


class AuditFailedError(CoreOSError):
    """Pre-launch self-audit returned BLOCK. `failed` holds check names only."""

    def __init__(self, failed: list[str]) -> None:
        super().__init__("self-audit BLOCK: " + ", ".join(failed))
        self.failed = list(failed)


@dataclass(frozen=True)
class AuditReport:
    verdict: str
    passed: tuple[str, ...]
    failed: tuple[str, ...]


def _tmp_writable(tmp_dir: str | None) -> bool:
    fd, path = tempfile.mkstemp(prefix="coreos-audit-", dir=tmp_dir)
    try:
        os.write(fd, _PROBE)
        os.close(fd)
        fd = -1
        with open(path, "rb") as fh:
            ok = fh.read() == _PROBE
    finally:
        if fd >= 0:
            os.close(fd)
        os.unlink(path)
    return ok and not os.path.exists(path)


def _missing_keys(keys: Iterable[str], env: Mapping[str, str]) -> list[str]:
    return [f"env_key:{k}" for k in keys if not str(env.get(k, "")).strip()]


def _run(name: str, check: Callable[[], Any]) -> list[str]:
    try:
        result = check()
    except Exception:
        return [name]
    if isinstance(result, list):
        return result
    return [] if result is True else [name]


def run_self_audit(*, tls_verify: Any, timezone: Any, required_env_keys: Iterable[str],
                   egress_check: Callable[[], Any] | None, env: Mapping[str, str] | None = None,
                   tmp_dir: str | None = None, locked_timezone: str | None = LOCKED_TIMEZONE) -> AuditReport:
    env = os.environ if env is None else env
    keys = list(required_env_keys)
    checks: list[tuple[str, Callable[[], Any]]] = [
        ("tls", lambda: tls_verify_ok(tls_verify) and not tls_env_failures(env)),
        ("timezone", lambda: timezone_ok(timezone, locked_timezone)
         and ("TZ" not in env or timezone_ok(env["TZ"], locked_timezone))),
        ("env_keys", lambda: _missing_keys(keys, env)),
        ("tmp_writable", lambda: _tmp_writable(tmp_dir)),
        ("egress", lambda: egress_check is not None and egress_check() is True),
    ]
    passed, failed = [], []
    for name, check in checks:
        bad = _run(name, check)
        (failed.extend(bad) if bad else passed.append(name))
    return AuditReport(BLOCK if failed else PASS, tuple(passed), tuple(failed))


def require_pass(**kwargs: Any) -> AuditReport:
    """Run the audit; raise AuditFailedError on BLOCK."""
    report = run_self_audit(**kwargs)
    if report.verdict != PASS:
        raise AuditFailedError(list(report.failed))
    return report
