"""Screen 6: backups, restore drills, dev ledger, suppression and A10 inbound."""
from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, model_validator

from .base import Ref, Strict

BackupSystem = Literal["AMB", "BDB", "HBC"]
RunStatus = Literal["OK", "FAILED", "UNKNOWN"]


class RestoreDrill(Strict):
    status: RunStatus
    performed_at: AwareDatetime


class BackupHistory(Strict):
    system: BackupSystem
    status: RunStatus
    last_backup_at: AwareDatetime | None
    restore_drills: tuple[RestoreDrill, ...]


class DevLedgerEvent(Strict):
    """dev_memory_events row."""
    event_id: int
    kind: Literal["PR", "CI", "MERGE", "NOTE"]
    ref: str
    commit_sha: str | None
    status: str
    recorded_at: AwareDatetime


class SuppressionStatus(Strict):
    version: int = Field(ge=0)
    total: int = Field(ge=0)


class A10InboundEvent(Strict):
    event_id: Ref
    outcome: str
    received_at: AwareDatetime


class OpsResponse(Strict):
    backups: tuple[BackupHistory, ...]
    dev_ledger: tuple[DevLedgerEvent, ...]
    suppression: SuppressionStatus
    a10_inbound: tuple[A10InboundEvent, ...]

    @model_validator(mode="after")
    def _all_three_backup_systems(self) -> "OpsResponse":
        if sorted(b.system for b in self.backups) != ["AMB", "BDB", "HBC"]:
            raise ValueError("AMB, BDB and HBC must each be reported once")
        return self
