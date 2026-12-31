"""Policy in front of the storage job: which mode applies, and whether anything old may be moved or deleted.

Deletion and pruning need all of: the policy module, R2 fully configured, and a network client. Otherwise the
wrapped function is not called at all.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Callable, Mapping

from ..errors import CoreOSError
from .hooks import CONNECTED, NOT_CONNECTED, Hooks, NotConnectedError

MIN_DAYS, MAX_DAYS = 6, 8  # four slots, one every 48 h
SLOTS, CADENCE_HOURS = 4, 48
DUAL = "R2_DRIVE_DUAL"


@dataclass(frozen=True)
class StorageStatus:
    status: str
    mode: str | None
    network: str
    retention_min_days: int | None
    retention_max_days: int | None
    archive_enabled: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "slots": SLOTS, "cadence_hours": CADENCE_HOURS}


@dataclass(frozen=True)
class Outcome:
    status: str  # "done", "frozen" or "not_connected"
    changed: int
    reason: str = ""


def network_status(load_http: Callable[[], Any] | None) -> str:
    """`load_http` is dr_storage.wire.load_http. It raises until the reviewed client is in place."""
    if load_http is None:
        return NOT_CONNECTED
    try:
        return CONNECTED if callable(load_http()) else NOT_CONNECTED
    except Exception:
        return NOT_CONNECTED


def storage_status(hooks: Hooks, env: Mapping[str, str], load_http: Callable[[], Any] | None = None) -> StorageStatus:
    network = network_status(load_http)
    try:
        policy = hooks.need("mode_selector").select(env)
        mode = str(getattr(policy.mode, "value", policy.mode))
        window = policy.drive.guaranteed, policy.drive.longest
        archive = policy.prune_allowed is True and mode == DUAL
    except CoreOSError as exc:
        return StorageStatus(NOT_CONNECTED, None, network, None, None, False, str(exc))
    if window != (MIN_DAYS * 24, MAX_DAYS * 24):
        return StorageStatus(NOT_CONNECTED, None, network, None, None, False, "retention window is not 6 to 8 days")
    if network != CONNECTED:
        return StorageStatus(NOT_CONNECTED, mode, network, MIN_DAYS, MAX_DAYS, False, "no network client")
    return StorageStatus(CONNECTED, mode, network, MIN_DAYS, MAX_DAYS, archive, "")


def _when_allowed(status: StorageStatus, action: Callable[[], int]) -> Outcome:
    if status.status != CONNECTED:
        return Outcome(NOT_CONNECTED, 0, status.reason)
    if status.archive_enabled is not True or status.mode != DUAL:
        return Outcome("frozen", 0, "R2 is not configured, so nothing is moved or deleted")
    return Outcome("done", action())


def archive_cold(status: StorageStatus, archive: Callable[[], Mapping[str, int]]) -> Outcome:
    """`archive` wraps dr_storage.retention_archiver.archive_cold_bodies."""
    return _when_allowed(status, lambda: sum(archive().values()))


def enforce_retention(status: StorageStatus, enforce: Callable[[], int]) -> Outcome:
    """`enforce` wraps dr_storage.retention_archiver.enforce_retention, which deletes old R2 backups."""
    return _when_allowed(status, enforce)


def require_connected(status: StorageStatus) -> None:
    """Call before a backup run: a run that cannot store anything must fail loudly."""
    if status.status != CONNECTED:
        raise NotConnectedError(f"backup storage: {status.reason}")
