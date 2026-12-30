"""Ephemeral /tmp workspace lifecycle (CORE-015).

    preflight -> create 0700 temp dir -> decrypt scoped session bundle (HKDF secret broker)
    -> run the injected task -> re-seal and persist the updated bundle -> secure wipe (finally)

The wipe runs in `finally`, so a crash inside the task still removes every file. The plaintext
bundle never touches disk here; the task gets it in memory and the workspace for scratch files.
Every string in the bundle is registered with the log redaction filter before the task runs.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ... import secret_broker as sb
from .errors import SandboxError, SandboxWipeError

MODE = 0o700
PREFIX = "coreos-sbx-"
_CHUNK = 64 * 1024
_MIN_REDACT_LEN = 8

Task = Callable[[Path, dict], "tuple[Any, dict | None]"]


@dataclass(frozen=True)
class SandboxResult:
    value: Any
    envelope: str        # the (possibly updated) bundle, sealed under the current key_version
    changed: bool


def _overwrite(path: str) -> None:
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    size = os.path.getsize(path)
    with open(path, "r+b", buffering=0) as fh:
        left = size
        while left > 0:
            n = min(_CHUNK, left)
            fh.write(b"\0" * n)
            left -= n
        os.fsync(fh.fileno())


def secure_wipe(path: Path | str) -> None:
    """Zero every regular file, then remove the tree. Links are unlinked, never followed or zeroed."""
    root = os.fspath(path)
    if not os.path.lexists(root):
        return
    try:
        for cur, dirs, _ in os.walk(root, followlinks=False):  # top-down: unlock dirs first
            os.chmod(cur, MODE)
            for d in dirs:
                p = os.path.join(cur, d)
                if not os.path.islink(p):
                    os.chmod(p, MODE)
        for cur, dirs, files in os.walk(root, topdown=False, followlinks=False):
            for f in files:
                p = os.path.join(cur, f)
                st = os.lstat(p)
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:  # never zero a hard-linked outside file
                    _overwrite(p)
                os.unlink(p)
            for d in dirs:
                p = os.path.join(cur, d)
                os.unlink(p) if os.path.islink(p) else os.rmdir(p)
        os.rmdir(root)
    except OSError:
        shutil.rmtree(root, ignore_errors=True)
    if os.path.lexists(root):
        raise SandboxWipeError("ephemeral workspace still present after wipe")


class EphemeralWorkspace:
    """Context manager: a fresh 0700 directory that is always wiped on exit."""

    def __init__(self, base_dir: Path | str | None = None, prefix: str = PREFIX) -> None:
        self._base = None if base_dir is None else os.fspath(base_dir)
        self._prefix = prefix
        self.path: Path | None = None

    def __enter__(self) -> Path:
        path = tempfile.mkdtemp(prefix=self._prefix, dir=self._base)
        self.path = Path(path)
        try:
            os.chmod(path, MODE)
            if stat.S_IMODE(os.lstat(path).st_mode) != MODE:
                raise SandboxError("workspace is not private (0700)")
        except BaseException:
            secure_wipe(path)
            raise
        return self.path

    def __exit__(self, *exc: object) -> None:
        if self.path is not None:
            secure_wipe(self.path)


def _register_secrets(value: Any) -> None:
    if isinstance(value, str):
        if len(value) >= _MIN_REDACT_LEN:
            sb._register(value)
    elif isinstance(value, dict):
        for v in value.values():
            _register_secrets(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _register_secrets(v)


def open_bundle(ring: sb.KeyRing, branch: str, account_id: str, envelope: str) -> dict:
    try:
        bundle = json.loads(sb.decrypt(ring, branch, account_id, envelope))
    except ValueError:
        raise SandboxError("session bundle is not valid JSON") from None
    if not isinstance(bundle, dict):
        raise SandboxError("session bundle must be a JSON object")
    if bundle.get("account_id", account_id) != account_id:
        raise SandboxError("session bundle belongs to another account")
    _register_secrets(bundle)
    return bundle


def run_in_sandbox(ring: sb.KeyRing, branch: str, account_id: str, envelope: str, task: Task, *,
                   persist: Callable[[str], None] | None = None,
                   preflight: Callable[[], None] | None = None,
                   base_dir: Path | str | None = None) -> SandboxResult:
    """Run `task(workspace, bundle) -> (value, updated_bundle | None)` in a wiped-on-exit dir."""
    if preflight is not None:
        preflight()  # raises before anything is decrypted or created
    with EphemeralWorkspace(base_dir) as ws:
        bundle = open_bundle(ring, branch, account_id, envelope)
        value, updated = task(ws, bundle)
        if updated is None:
            return SandboxResult(value, envelope, False)
        if not isinstance(updated, dict) or updated.get("account_id", account_id) != account_id:
            raise SandboxError("updated bundle must be a JSON object for the same account")
        _register_secrets(updated)
        sealed = sb.encrypt(ring, branch, account_id, json.dumps(updated, sort_keys=True).encode())
        if persist is not None:
            persist(sealed)
        return SandboxResult(value, sealed, True)
