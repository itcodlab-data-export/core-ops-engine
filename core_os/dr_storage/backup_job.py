"""Backup job: seal AMB, BDB and HBC, then copy the set to every configured destination.

python -m core_os.dr_storage.backup_job [--archive-cold]
Exit 0 = all three streams stored everywhere, 1 = something failed, 2 = not configured.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from ..db import Database
from ..errors import CoreOSError
from .drive_slot_rotator import DriveSlotRotator
from .errors import StorageConfigError
from .offload import MemoryStore, pack_set, upload_set
from .r2_s3_transport import R2Transport
from .retention_archiver import archive_cold_bodies, disk_usage, enforce_retention
from .wire import HttpCall, load_http, require

Destination = Callable[[Mapping[str, bytes]], Any]


def load_toolkit() -> Any:
    """core_os.backup_vault (CORE-023 Part A). Loaded late because it arrives in its own pull request."""
    try:
        from .. import backup_vault as backups
    except ImportError:
        raise StorageConfigError("core_os.backup_vault is not installed (merge CORE-023 Part A first)") from None
    return backups


def safe_error(exc: Exception) -> str:
    return str(exc) if isinstance(exc, CoreOSError) else type(exc).__name__


def destinations(env: Mapping[str, str], http: HttpCall, now: datetime) -> tuple[dict[str, Destination], Any]:
    """Every destination whose first setting is present. A half-configured one is an error, not a skip."""
    found: dict[str, Destination] = {}
    r2 = None
    if any(env.get(n) for n in ("R2_ACCOUNT_ID", "R2_BUCKET", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")):
        r2 = R2Transport.from_env(env, http)
        found["r2"] = lambda files: {"objects": upload_set(r2, files), "expired": enforce_retention(r2, now)}
    if any(value for name, value in env.items() if name.startswith("GDRIVE_")):
        drive = DriveSlotRotator.from_env(env, http)
        found["drive"] = lambda files: {"slot": drive.upload(pack_set(files)).number}
    if not found:
        raise StorageConfigError("no backup destination configured (R2 or Drive)")
    return found, r2


def run(runner_type: Any, cipher: Any, sources: Mapping, targets: Mapping[str, Destination],
        now: datetime) -> dict[str, Any]:
    """Each destination is tried even if another fails."""
    staged = MemoryStore()
    reports = runner_type(cipher, staged, sources, now=lambda: now).run_all()
    result: dict[str, Any] = {"streams": {r.stream: r.error or "OK" for r in reports.values()}, "stored": {}}
    result["ok"] = all(r.ok for r in reports.values())
    for name, target in targets.items():
        try:
            result["stored"][name] = target(staged.files)
        except Exception as exc:
            result["ok"] = False
            result["stored"][name] = f"FAILED: {safe_error(exc)}"
    return result


def build_sources(toolkit: Any, db: Database, repo: Path) -> dict:
    from ..backup_vault import sources as src  # only reached after load_toolkit succeeded
    full = src.database_source(db)
    memory = src.database_source(db, src.MEMORY_TABLES)
    whole = src.combined_source({"db": full, "memory": memory, "system": src.directory_source(repo)})
    return {toolkit.Stream.AMB: memory, toolkit.Stream.BDB: full, toolkit.Stream.HBC: whole}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="backup_job")
    parser.add_argument("--archive-cold", action="store_true", help="after a good backup, move >90 day bodies to R2")
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    try:
        toolkit = load_toolkit()
        cipher = toolkit.StreamCipher.from_env()
        db = Database(*require(os.environ, "CORE_OS_DSN"))
        targets, r2 = destinations(os.environ, load_http(), now)
        if args.archive_cold and r2 is None:
            raise StorageConfigError("cold archive needs R2: Drive slots rotate and would overwrite it")
        result = run(toolkit.BackupRunner, cipher, build_sources(toolkit, db, Path.cwd()), targets, now)
        if args.archive_cold and result["ok"]:
            result["archived"] = archive_cold_bodies(db, r2, cipher, now)
        usage = disk_usage(db)
        result["db"] = {"mb": round(usage.used_mb, 1), "percent": round(usage.percent, 1), "alert": usage.alert}
    except StorageConfigError as exc:
        print(f"backup_job: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"backup_job: {safe_error(exc)}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
