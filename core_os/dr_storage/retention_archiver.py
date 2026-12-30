"""Disk guard for the 1 GB database (alert at 750 MB), cold archive runs and 30-day backup retention."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, Protocol

from ..db import Database
from .cold_archive import SELECT, Cipher, archive_batch
from .errors import StorageError
from .offload import STREAMS, Store, newest_age_hours, parse_name

LIMIT_MB = 1000.0  # decimal megabytes: reaches the alert slightly early rather than late
ALERT_MB = 750.0
KEEP_DAYS = 30
KEEP_MIN = 4  # finished backups per stream that stay, whatever their age
FRESH_HOURS = 48.0


class DeletingStore(Store, Protocol):
    def delete(self, name: str) -> None: ...


@dataclass(frozen=True)
class DiskUsage:
    used_mb: float

    @property
    def percent(self) -> float:
        return 100 * self.used_mb / LIMIT_MB

    @property
    def alert(self) -> bool:
        return self.used_mb >= ALERT_MB


def disk_usage(db: Database) -> DiskUsage:
    with db.session() as conn:
        size = conn.execute("SELECT pg_database_size(current_database()) AS n").fetchone()["n"]
    return DiskUsage(size / 1_000_000)


def archive_cold_bodies(db: Database, store: Store, cipher: Cipher, now: datetime, batch: int = 500,
                        max_batches: int = 200) -> dict[str, int]:
    """Archive every eligible table. PostgreSQL reuses the freed space after autovacuum."""
    moved = dict.fromkeys(SELECT, 0)
    for table in SELECT:
        for _ in range(max_batches):
            count = archive_batch(db, store, cipher, table, now, batch)
            moved[table] += count
            if count < batch:
                break
    return moved


def expired_backups(names: Iterable[str], now: datetime) -> list[str]:
    """Backup objects past 30 days, manifests first. Cold archives and unknown names are never listed."""
    names = list(names)
    age = newest_age_hours(names, now)
    if age is None or not 0 <= age <= FRESH_HOURS:
        raise StorageError("newest backup is missing or stale: refusing to delete older ones")
    parsed = [(name, p) for name in names if (p := parse_name(name))]
    keep = set()
    for stream in STREAMS:
        finished = sorted((p[1] for _, p in parsed if p[0] == stream and p[3] == "manifest.json"), reverse=True)
        keep |= {(stream, backup_id) for backup_id in finished[:KEEP_MIN]}
    cutoff = now - timedelta(days=KEEP_DAYS)
    old = [name for name, p in parsed if p[2] < cutoff and (p[0], p[1]) not in keep]
    return sorted(old, key=lambda n: (not n.endswith(".manifest.json"), n))


def enforce_retention(store: DeletingStore, now: datetime) -> int:
    names = [name for stream in STREAMS for name in store.names(f"{stream}/")]
    expired = expired_backups(names, now)
    for name in expired:
        store.delete(name)
    return len(expired)
