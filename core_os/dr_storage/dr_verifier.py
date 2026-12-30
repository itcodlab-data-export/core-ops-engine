"""Break-glass recovery rehearsal. Reads stored backups, changes nothing.

python -m core_os.dr_storage.dr_verifier --from r2|drive|DIRECTORY|SLOT_FILE [--break-glass]

Checks: key separation, all three streams present, a full restore drill each, age within 48 hours.
--break-glass is for a machine without any ROOT_MASTER_KEY*; a backup key equal to a loaded root key still
fails. A downloaded Drive slot file works without network or Google access.
Exit 0 = recoverable, 1 = a check failed, 2 = not configured.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .backup_job import load_toolkit, safe_error
from .drive_slot_rotator import DriveSlotRotator
from .errors import StorageConfigError
from .offload import STREAMS, MemoryStore, Store, parse_name, unpack_set
from .r2_s3_transport import R2Transport
from .wire import load_http

SLA = timedelta(hours=48)
CLOCK_SKEW = timedelta(minutes=5)


def open_store(where: str, env: Mapping[str, str]) -> Store:
    if where == "r2":
        return R2Transport.from_env(env, load_http())
    if where == "drive":
        drive = DriveSlotRotator.from_env(env, load_http())
        return unpack_set(drive.download(drive.newest().number))
    path = Path(where)
    if path.is_file():
        return unpack_set(path.read_bytes())
    if path.is_dir():
        files = {p.relative_to(path).as_posix(): p for p in path.rglob("*") if p.is_file()}
        return MemoryStore({name: p.read_bytes() for name, p in files.items() if parse_name(name)})
    raise StorageConfigError("--from must be r2, drive, a folder or a slot file")


def _age(created_at: str | None, now: datetime) -> tuple[float | None, str | None]:
    if created_at is None:
        return None, "no verified creation time"
    age = now - datetime.fromisoformat(created_at)
    hours = round(age.total_seconds() / 3600, 2)
    if age < -CLOCK_SKEW:
        return hours, "backup is dated in the future"
    return hours, f"older than {SLA.total_seconds() / 3600:.0f} h" if age > SLA else None


def verify(toolkit: Any, store: Store, env: Mapping[str, str], now: datetime, *, break_glass: bool = False) -> dict:
    report: dict[str, Any] = {"passed": False, "break_glass": break_glass, "key_separation": "FAIL", "streams": {}}
    try:
        cipher = toolkit.StreamCipher.from_env(env, allow_missing_root=break_glass)
    except Exception as exc:
        report["error"] = safe_error(exc)
        return report
    root_loaded = any(name.startswith("ROOT_MASTER_KEY") for name in env)
    report["key_separation"] = "PASS" if root_loaded else "NOT_PROVEN_ROOT_KEY_LOST"
    for name in STREAMS:
        drill = toolkit.run_drill(cipher, store, toolkit.Stream(name))
        hours, late = _age(drill.created_at, now) if drill.passed else (None, None)
        error = drill.error if not drill.passed else late
        report["streams"][name] = {"ok": error is None and drill.passed, "backup_id": drill.backup_id,
                                   "age_hours": hours, "items": drill.items, "rows": drill.rows, "error": error}
    report["passed"] = all(s["ok"] for s in report["streams"].values())
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dr_verifier")
    parser.add_argument("--from", dest="where", required=True)
    parser.add_argument("--break-glass", action="store_true", help="the root key is lost; open with the backup key only")
    args = parser.parse_args(argv)
    try:
        report = verify(load_toolkit(), open_store(args.where, os.environ), os.environ,
                        datetime.now(timezone.utc), break_glass=args.break_glass)
    except StorageConfigError as exc:
        print(f"dr_verifier: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"dr_verifier: {safe_error(exc)}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
