"""Evening job: python -m core_os.heartbeat.digest_job

A part that cannot be read shows as n/a, and the line still goes out.
Env: NTFY_TOPIC_URL, CORE_OS_DSN, R2_* or GDRIVE_*, CU_USED_HOURS (optional), LAST_COMMIT_EPOCH, REPO_LABEL.
Exit 0 = sent, 1 = could not send, 2 = not configured.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from ..db import Database
from ..dr_storage.backup_job import safe_error
from ..dr_storage.drive_slot_rotator import DriveSlotRotator
from ..dr_storage.errors import StorageConfigError
from ..dr_storage.offload import newest_age_hours
from ..dr_storage.r2_s3_transport import R2Transport
from ..dr_storage.wire import HttpCall, load_http, require
from .deadman_digest import Digest, collect_db, publish_digest, publish_keepalive
from .ntfy_router import NtfyRouter


def _or_none(read: Callable[[], Any]) -> Any:
    try:
        return read()
    except Exception as exc:
        print(f"digest_job: a reading is unavailable: {safe_error(exc)}", file=sys.stderr)
        return None


def backup_age(env: Mapping[str, str], http: HttpCall, now: datetime) -> float | None:
    if env.get("R2_BUCKET"):
        return newest_age_hours(R2Transport.from_env(env, http).names(""), now)
    written = DriveSlotRotator.from_env(env, http).newest().written_at
    return (now - written).total_seconds() / 3600


def run(env: Mapping[str, str], http: HttpCall, now: datetime) -> None:
    router = NtfyRouter.from_env(env, http)
    disk, channels, failed = _or_none(lambda: collect_db(Database(*require(env, "CORE_OS_DSN")))) or (None, None, None)
    cu = None
    if env.get("CU_USED_HOURS"):  # set but unreadable is a fault, unlike not set
        cu = _or_none(lambda: float(env["CU_USED_HOURS"]))
        cu = float("nan") if cu is None else cu
    publish_digest(router, Digest(_or_none(lambda: backup_age(env, http, now)), disk, cu, channels, failed))
    if env.get("LAST_COMMIT_EPOCH"):
        last = datetime.fromtimestamp(int(env["LAST_COMMIT_EPOCH"]), timezone.utc)
        publish_keepalive(router, {env.get("REPO_LABEL") or "core-os": last}, now)


def main() -> int:
    try:
        run(os.environ, load_http(), datetime.now(timezone.utc))
    except StorageConfigError as exc:
        print(f"digest_job: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"digest_job: {safe_error(exc)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
