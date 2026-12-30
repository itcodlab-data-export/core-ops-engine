"""Screen 5: connected channels, adapter health and onboarding."""
from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, StrictBool, field_validator

from .base import AuditRecord, ChannelName, Reason, Ref, Strict


class ConnectedChannel(Strict):
    channel: ChannelName
    account_ref: Ref
    status: Literal["ACTIVE", "INACTIVE", "COOLDOWN", "SUSPENDED", "RETIRED"]  # account_pools.status
    warmup_day: int | None = Field(default=None, ge=0)
    warmup_daily_cap: int | None = Field(default=None, ge=0)
    cooldown_until: AwareDatetime | None = None


class AdapterHealth(Strict):
    adapter: Ref
    status: Literal["HEALTHY", "DEGRADED", "DOWN", "UNKNOWN"]
    checked_at: AwareDatetime | None = None


class WarmupTier(Strict):
    below_age_days: int = Field(gt=0)
    max_sends_per_day: int = Field(ge=0)


class CooldownTier(Strict):
    strike: int = Field(ge=1)
    cooldown_hours: int | None  # None = account retired


class ChannelState(Strict):
    """Live part, from the channels port."""
    channels: tuple[ConnectedChannel, ...]
    adapters: tuple[AdapterHealth, ...] = Field(min_length=5, max_length=5)


class ChannelsResponse(ChannelState):
    warmup_tiers: tuple[WarmupTier, ...]
    cooldown_tiers: tuple[CooldownTier, ...]


class OnboardingRequest(Strict):
    channel: ChannelName
    account_ref: Ref
    owner_authorized: StrictBool  # the account owner agreed to connect it
    reason: Reason = "channel onboarding"

    @field_validator("owner_authorized")
    @classmethod
    def _must_be_authorized(cls, value: bool) -> bool:
        if not value:
            raise ValueError("owner authorization is required")
        return value


class OnboardingResponse(Strict):
    onboarding_id: Ref
    channel: ChannelName
    account_ref: Ref
    status: Literal["PENDING_OWNER_AUTH", "IN_PROGRESS"]
    audit: AuditRecord
