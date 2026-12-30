"""Screen 1: overview and kill switch."""
from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, StrictBool

from .base import AuditRecord, Percent, Reason, Strict

GatewayState = Literal["HEALTHY", "GATEWAY_DEGRADED", "UNKNOWN"]
KvState = Literal["HEALTHY", "DEGRADED", "DISABLED", "UNKNOWN"]


class ChannelCounts(Strict):
    active: int = Field(ge=0)
    paused: int = Field(ge=0)
    total: int = Field(ge=0)


class GatewayStatus(Strict):
    state: GatewayState
    reason: str | None = None
    last_heartbeat_at: AwareDatetime | None = None


class OverviewReading(Strict):
    """Raw figures from the overview port. None means unknown and is judged as the worst case."""
    kill_switch_engaged: StrictBool | None
    kill_switch_changed_at: AwareDatetime | None = None
    neon_used_cu_hours: float | None
    neon_budget_cu_hours: float
    eac_watermark_lag_ms: int | None = Field(default=None, ge=0)
    eac_daily_quota_percent: Percent | None = None
    gateway: GatewayStatus
    channels: ChannelCounts
    kv_cache: KvState


class KillSwitchStatus(Strict):
    state: Literal["ON", "OFF", "UNKNOWN"]
    engaged: bool  # True when UNKNOWN
    changed_at: AwareDatetime | None


class NeonStatus(Strict):
    used_cu_hours: float | None
    budget_cu_hours: float
    cu_percent: Percent | None
    tier: Literal["NORMAL", "THROTTLE", "SOFT_STOP", "HARD_STOP"]
    tier_thresholds_percent: tuple[int, int, int] = (75, 85, 95)


class EacStatus(Strict):
    watermark_lag_ms: int | None
    max_lag_ms: int
    stale: bool
    daily_quota_percent: Percent | None


class KvStatus(Strict):
    status: KvState
    read_only: Literal[True] = True


class OverviewResponse(Strict):
    kill_switch: KillSwitchStatus
    neon: NeonStatus
    eac: EacStatus
    gateway: GatewayStatus
    channels: ChannelCounts
    kv_cache: KvStatus
    generated_at: AwareDatetime


class KillSwitchRequest(Strict):
    engaged: StrictBool
    reason: Reason


class KillSwitchResponse(Strict):
    engaged: bool
    sync: Literal["PUSHED", "PENDING_RETRY"]
    audit: AuditRecord
