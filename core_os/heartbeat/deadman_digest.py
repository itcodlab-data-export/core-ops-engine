"""Daily dead-man digest (R5) and the 60-day cron keepalive check (P1-25).

One line of numbers goes out every evening, healthy or not. The silence is the alarm: if the line does not
arrive, the scheduler, the network or the job itself is down.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Mapping

from ..cu_guard import NEON_FREE_CU_HOURS, THROTTLE_AT
from ..db import Database
from ..dr_storage.retention_archiver import FRESH_HOURS, DiskUsage, disk_usage
from .ntfy_router import NtfyRouter

KEEPALIVE_DAYS = 45


@dataclass(frozen=True)
class Digest:
    """None means the value could not be read."""
    backup_age_hours: float | None
    db: DiskUsage | None
    cu_hours: float | None
    active_channels: int | None
    failed_jobs: int | None


def _known(value: float | None) -> bool:
    return value is not None and math.isfinite(value) and value >= 0


def is_healthy(d: Digest) -> bool:
    """Unknown counts as unhealthy, except CU: its usage source is still an open decision (see STATE.md)."""
    return (_known(d.backup_age_hours) and d.backup_age_hours <= FRESH_HOURS
            and d.db is not None and _known(d.db.used_mb) and not d.db.alert
            and (d.cu_hours is None or (_known(d.cu_hours) and d.cu_hours < THROTTLE_AT * NEON_FREE_CU_HOURS))
            and _known(d.active_channels) and d.failed_jobs == 0)


def summary(d: Digest) -> str:
    def show(value: float | None, form: str) -> str:
        return format(value, form) if _known(value) else "n/a"

    percent = None if d.cu_hours is None else 100 * d.cu_hours / NEON_FREE_CU_HOURS
    used, share = (d.db.used_mb, d.db.percent) if d.db else (None, None)
    return (f"{'OK' if is_healthy(d) else 'CHECK'} | backup {show(d.backup_age_hours, '.1f')} h"
            f" | DB {show(used, '.0f')} MB ({show(share, '.0f')}%) | CU {show(percent, '.0f')}%"
            f" | channels {show(d.active_channels, 'd')} | failed jobs {show(d.failed_jobs, 'd')}")


def collect_db(db: Database) -> tuple[DiskUsage, int, int]:
    """(disk, active channels, jobs that need a person: unresolved sends plus dead-lettered events)."""
    with db.session() as conn:
        row = conn.execute("""
            SELECT (SELECT count(DISTINCT (branch, platform)) FROM account_pools WHERE status = 'ACTIVE') AS channels,
                   (SELECT count(*) FROM mbc_jobs WHERE state IN ('UNKNOWN','RECONCILIATION_REQUIRED'))
                   + (SELECT count(*) FROM transactional_outbox WHERE status = 'DLQ') AS failed""").fetchone()
    return disk_usage(db), row["channels"], row["failed"]


def idle_repos(last_commits: Mapping[str, datetime], now: datetime) -> dict[str, int]:
    """Repos at 45+ days without a commit. GitHub pauses scheduled workflows of public repos at 60."""
    idle = {name: now - when for name, when in last_commits.items()}
    return {name: gap.days for name, gap in sorted(idle.items()) if gap >= timedelta(days=KEEPALIVE_DAYS)}


def publish_digest(router: NtfyRouter, d: Digest) -> bool:
    return router.publish("daily-digest", "Core OS daily digest", summary(d), 2 if is_healthy(d) else 4)


def publish_keepalive(router: NtfyRouter, last_commits: Mapping[str, datetime], now: datetime) -> dict[str, int]:
    idle = idle_repos(last_commits, now)
    for name, days in idle.items():
        router.publish(f"keepalive-{name.lower()}", "KEEPALIVE_REQUIRED",
                       f"KEEPALIVE_REQUIRED | {name} | idle {days} days | cron pauses at 60", 4)
    return idle
