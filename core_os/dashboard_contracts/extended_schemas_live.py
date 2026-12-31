"""Contracts of feeds 3 to 7. The envelope and the base types are in extended_schemas.py."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, Field, StringConstraints

from .extended_schemas import (ChannelValidation, Count, Deliverability, Envelope, GateResults, Percent, Ref, Strict,
                               Strikes)


class GateMatrix(Strict):
    window_hours: Annotated[int, Field(ge=1)]
    evaluations: Count
    registry_errors: Count
    gates: Annotated[list[GateResults], Field(min_length=4, max_length=4)]
    deliverability: Deliverability


class WindowUse(Strict):
    window: Literal["hourly", "daily", "weekly", "pending"]
    used: Count
    ceiling: Annotated[int, Field(gt=0)]
    percent: Percent
    at_limit: bool


class AccountUse(Strict):
    account_ref: Ref
    channel: str
    windows: Annotated[list[WindowUse], Field(min_length=4, max_length=4)]


class RateLimits(Strict):
    accounts: list[AccountUse]
    next_cursor: str | None


class Probe(Strict):
    name: str
    result: Literal["UP", "DOWN", "UNKNOWN"]
    latency_ms: Percent | None


class Watchdog(Strict):
    state: Literal["HEALTHY", "GATEWAY_DEGRADED", "UNKNOWN"]
    degraded: bool
    reason: str | None
    heartbeat_at: AwareDatetime | None
    heartbeat_age_s: Count | None
    heartbeat_stale: bool
    probes: list[Probe]


class SuppressionEntry(Strict):
    contact_ref: Annotated[str, StringConstraints(pattern=r"^c_[0-9a-f]{16}$")]
    suppression_version: Count
    reason: str
    source: str
    created_at: AwareDatetime


class Suppression(Strict):
    scope: Literal["global", "tenant"]
    suppression_version: Count | None
    total: Count | None
    entries: list[SuppressionEntry]
    next_cursor: str | None


class ReviewLink(Strict):
    ticket_id: Ref
    url: Annotated[str, StringConstraints(pattern=r"^http://(127\.0\.0\.1|100\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d{1,5}/review/")] = Field(repr=False)
    expires_at: AwareDatetime


# Contract name -> model. The names are those of control_bridge's pinned contract.
FEEDS: dict[str, type[Envelope[Any]]] = {
    "channelValidation": Envelope[ChannelValidation], "strikes": Envelope[Strikes], "gateMatrix": Envelope[GateMatrix],
    "rateLimits": Envelope[RateLimits], "watchdog": Envelope[Watchdog], "suppression": Envelope[Suppression],
    "reviewLink": Envelope[ReviewLink],
}


def validate(name: str, payload: Any) -> Envelope[Any]:
    """Raises pydantic.ValidationError when one feed's answer leaves the contract."""
    return FEEDS[name].model_validate(payload)
