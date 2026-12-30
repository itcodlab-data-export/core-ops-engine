"""X6 pre-flight: every required resource must answer before a run starts. One failure blocks the run."""
from __future__ import annotations

import hmac
import re
from pathlib import Path
from typing import Callable, Mapping

from .. import safety_guard
from ..db import Database
from ..errors import CoreOSError
from .ntfy_router import NtfyRouter

REQUIRED = ("database", "backup_storage", "eac", "safety_guard")
HASH_ENV = "EXPECTED_SAFETY_GUARD_SHA256"
Check = Callable[[], object]  # returns normally = healthy, raises = failed


class PreflightBlockedError(CoreOSError):
    def __init__(self, failures: Mapping[str, str], alerted: bool) -> None:
        super().__init__("pre-flight blocked: " + ", ".join(f"{k}={v}" for k, v in failures.items()))
        self.failures, self.alerted = dict(failures), alerted


class HashMismatch(CoreOSError):
    """safety_guard.py is not the reviewed version, or no expected hash is set."""


def check_database(db: Database) -> Check:
    def check() -> None:
        with db.session() as conn:
            conn.execute("SELECT 1 FROM schema_migrations LIMIT 1")
    return check


def check_storage(store) -> Check:
    return lambda: store.names("AMB/")


def check_safety_guard(env: Mapping[str, str], path: Path | None = None) -> Check:
    def check() -> None:
        want = (env.get(HASH_ENV) or "").strip().lower()
        have = safety_guard.digest(path or Path(safety_guard.__file__))
        if not re.fullmatch(r"[0-9a-f]{64}", want) or not hmac.compare_digest(want, have):
            raise HashMismatch("safety_guard hash mismatch")
    return check


def _code(exc: Exception) -> str:
    """A short code only: exception text can hold a DSN, a URL or personal data."""
    status = getattr(exc, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return f"HTTP_{status}"
    return "HASH_MISMATCH" if isinstance(exc, HashMismatch) else type(exc).__name__


def run_preflight(checks: Mapping[str, Check], router: NtfyRouter) -> dict[str, str]:
    """Run every check, then alert once. Raises even if the alert itself cannot be delivered."""
    failures = {name: "CHECK_MISSING" for name in REQUIRED if name not in checks}
    for name, check in checks.items():
        try:
            check()
        except Exception as exc:
            failures[name] = _code(exc)
    if not failures:
        return dict.fromkeys(checks, "PASS")
    try:
        text = "BLOCKED | " + " | ".join(f"{k}: {v}" for k, v in sorted(failures.items()))
        alerted = router.publish("preflight-blocked", "Core OS pre-flight blocked", text, 5)
    except Exception:
        alerted = False
    raise PreflightBlockedError(failures, alerted)
