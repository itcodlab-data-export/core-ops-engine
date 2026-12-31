"""Choose the backup storage mode from what is configured. No payment card is ever needed for DRIVE_ONLY_4SLOT.

R2 fully set and Drive fully set -> R2_DRIVE_DUAL. R2 not set at all -> DRIVE_ONLY_4SLOT.
Anything half set is an error: falling back quietly would hide a broken R2 setup.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping

from ..errors import CoreOSError

R2_ENV = ("R2_ACCOUNT_ID", "R2_BUCKET", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")
SLOT_ENV = tuple(f"GDRIVE_SLOT_{n}_FILE_ID" for n in range(1, 5))
DRIVE_ENV = ("GDRIVE_SERVICE_ACCOUNT_JSON", *SLOT_ENV)
SLOTS = 4
CADENCE_HOURS = 48
R2_RETENTION_HOURS = 30 * 24


class PolicyError(CoreOSError):
    """The storage settings do not give a safe mode."""


class PruneFrozenError(CoreOSError):
    """Old bodies must stay in the database: there is no permanent place to archive them."""


class Mode(str, Enum):
    R2_DRIVE_DUAL = "R2_DRIVE_DUAL"
    DRIVE_ONLY_4SLOT = "DRIVE_ONLY_4SLOT"


@dataclass(frozen=True)
class Coverage:
    """How far back the oldest stored backup reaches, in hours."""
    guaranteed: int  # just after a slot was overwritten
    longest: int  # just before the next one is


@dataclass(frozen=True)
class Policy:
    mode: Mode
    drive: Coverage
    longest_hours: int
    cold_archive_enabled: bool

    @property
    def prune_allowed(self) -> bool:
        return self.cold_archive_enabled


def slot_coverage(slots: int = SLOTS, cadence_hours: int = CADENCE_HOURS) -> Coverage:
    if slots < 2 or cadence_hours <= 0:
        raise PolicyError("rotation needs at least two slots and a positive cadence")
    return Coverage((slots - 1) * cadence_hours, slots * cadence_hours)


def _state(env: Mapping[str, str], names: tuple[str, ...], label: str) -> bool:
    """True = all set, False = none set. An empty value counts as not set, as CI passes missing secrets."""
    missing = [name for name in names if not (env.get(name) or "").strip()]
    if missing and len(missing) < len(names):
        raise PolicyError(f"{label} is only partly configured; missing: {', '.join(missing)}")
    return not missing


def select(env: Mapping[str, str]) -> Policy:
    r2, drive = _state(env, R2_ENV, "R2"), _state(env, DRIVE_ENV, "Drive")
    if not drive:
        raise PolicyError("Drive slots are not configured; both modes need them")
    if len({env[name].strip() for name in SLOT_ENV}) != SLOTS:
        raise PolicyError("the four Drive slots must be four different files")
    coverage = slot_coverage()
    if r2:
        return Policy(Mode.R2_DRIVE_DUAL, coverage, max(R2_RETENTION_HOURS, coverage.longest), True)
    return Policy(Mode.DRIVE_ONLY_4SLOT, coverage, coverage.longest, False)


def assert_prune_allowed(policy: Policy) -> None:
    """Call before any step that moves or trims old bodies."""
    if policy.mode is not Mode.R2_DRIVE_DUAL or not policy.prune_allowed:
        raise PruneFrozenError("90-day archive and prune are off: Drive slots are overwritten, so R2 is required")


def describe(policy: Policy) -> str:
    days = policy.drive.guaranteed // 24, policy.drive.longest // 24
    archive = "on" if policy.prune_allowed else "off (nothing is pruned)"
    return f"{policy.mode.value} | Drive window {days[0]} to {days[1]} days | 90-day archive {archive}"
