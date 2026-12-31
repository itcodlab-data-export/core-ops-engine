"""Break-glass guard: opening backups without the root key is off by default, short-lived and always recorded.

The trail is a chain of HMACs keyed from BACKUP_MASTER_KEY, so an edited, reordered or removed middle entry
is detected. Removing entries from the end is detected only against a head value kept somewhere else.
"""
from __future__ import annotations

import ast
import hmac
import inspect
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..errors import CoreOSError
from ..secret_broker import _decode_key

FLAG = "allow_missing_root"
GRANT_TTL = timedelta(minutes=60)
GENESIS = "0" * 64


class BreakGlassError(CoreOSError):
    """Refused, or the trail cannot be trusted."""


class Reason(str, Enum):  # fixed codes, so no free text can carry personal data into the trail
    ROOT_KEY_LOST = "ROOT_KEY_LOST"
    REHEARSAL = "REHEARSAL"


def check_separation(env: Mapping[str, str], allow_missing_root: bool = False) -> bytes:
    """Return the backup key only if it differs from every loaded root key."""
    backup = _decode_key("BACKUP_MASTER_KEY", env.get("BACKUP_MASTER_KEY") or "")
    roots = [_decode_key(name, value) for name, value in env.items() if name.startswith("ROOT_MASTER_KEY")]
    if any(secrets.compare_digest(backup, root) for root in roots):
        raise BreakGlassError("BACKUP_MASTER_KEY must differ from every ROOT_MASTER_KEY*")
    if not roots and not allow_missing_root:
        raise BreakGlassError("no ROOT_MASTER_KEY* loaded, and break-glass was not requested")
    return backup


def default_is_off(function: Callable) -> bool:
    """True only if the function has the flag and its default is exactly False."""
    parameter = inspect.signature(function).parameters.get(FLAG)
    return parameter is not None and parameter.default is False


def forced_on(path: str, source: str) -> list[str]:
    """Places in non-test code that switch the flag on for good: a True argument or a default that is not False."""
    found: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            found += [node.lineno for k in node.keywords
                      if k.arg == FLAG and isinstance(k.value, ast.Constant) and k.value.value is not False]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args, spec = node.args, node.args.posonlyargs + node.args.args
            pairs = [*zip(spec[len(spec) - len(args.defaults):], args.defaults), *zip(args.kwonlyargs, args.kw_defaults)]
            found += [node.lineno for arg, default in pairs if arg.arg == FLAG and default is not None
                      and not (isinstance(default, ast.Constant) and default.value is False)]
    return [f"{path}:{line}" for line in sorted(found)]


@dataclass(frozen=True)
class Grant:
    reason: Reason
    expires_at: datetime

    def allows(self, now: datetime) -> bool:
        return self.expires_at - GRANT_TTL <= now < self.expires_at


class Trail:
    def __init__(self, path: Path, backup_key: bytes) -> None:
        self._path = Path(path)
        self._key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"core-os/break-glass-trail/v1").derive(backup_key)

    def __repr__(self) -> str:
        return "Trail([REDACTED])"

    def _mac(self, previous: str, body: dict) -> str:
        text = previous + json.dumps(body, sort_keys=True, separators=(",", ":"))
        return hmac.new(self._key, text.encode(), "sha256").hexdigest()

    def verify(self, expected_head: str | None = None) -> tuple[list[dict], str]:
        """Return (entries, head). Raises if any entry does not fit the chain."""
        entries, head = [], GENESIS
        try:
            for line in self._path.read_text(encoding="utf-8").splitlines() if self._path.exists() else []:
                record = json.loads(line)
                if not hmac.compare_digest(self._mac(head, record["body"]), record["mac"]):
                    raise ValueError
                entries.append(record["body"])
                head = record["mac"]
        except (ValueError, KeyError, TypeError):
            raise BreakGlassError(f"audit trail is damaged at entry {len(entries) + 1}") from None
        if expected_head is not None and not hmac.compare_digest(head, expected_head):
            raise BreakGlassError("audit trail does not end at the expected entry")
        return entries, head

    def append(self, body: dict) -> str:
        """One writer at a time; the entry is on disk before this returns."""
        lock = self._path.with_name(self._path.name + ".lock")
        try:
            os.close(os.open(lock, os.O_CREAT | os.O_EXCL, 0o600))
        except OSError as exc:
            raise BreakGlassError(f"audit trail cannot be locked ({type(exc).__name__})") from None
        try:
            mac = self._mac(self.verify()[1], body)
            handle = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(handle, "a", encoding="utf-8") as out:
                out.write(json.dumps({"body": body, "mac": mac}, sort_keys=True) + "\n")
                out.flush()
                os.fsync(out.fileno())
        except OSError as exc:
            raise BreakGlassError(f"audit trail cannot be written ({type(exc).__name__})") from None
        finally:
            lock.unlink()
        return mac


def authorize(env: Mapping[str, str], reason: Reason, trail_path: Path, now: datetime) -> Grant:
    """Record first, then grant. No record, no grant. Refused while any root key is still loaded."""
    reason = Reason(reason)
    backup = check_separation(env, allow_missing_root=True)
    if any(name.startswith("ROOT_MASTER_KEY") for name in env):
        raise BreakGlassError("a root key is loaded: use the normal restore")
    expires = now.astimezone(timezone.utc) + GRANT_TTL
    Trail(trail_path, backup).append({"action": "BREAK_GLASS", "reason": reason.value,
                                      "at": now.astimezone(timezone.utc).isoformat(), "expires_at": expires.isoformat()})
    return Grant(reason, expires)
