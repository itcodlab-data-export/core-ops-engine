"""Response models of feeds 3 to 6. The base types are in models.py."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StringConstraints

from .models import Count, Ref, Strict


class LayerResult(Strict):
    layer_id: str
    name: str
    status: Literal["PROTECTIVE", "DECLINED"]
    passed: Count
    blocked: Count
    last_result: Literal["PASS", "BLOCK"] | None
    last_reason: str | None
    last_evaluated_at: AwareDatetime | None


class GateResults(Strict):
    gate: Literal[1, 2, 3, 4]
    layers: list[LayerResult]


class DeliverabilityResult(Strict):
    check_id: str
    name: str | None
    result: Literal["PASS", "FAIL", "UNKNOWN"]
    checked_at: AwareDatetime | None


class Deliverability(Strict):
    connected: bool
    code: str | None
    checks: list[DeliverabilityResult]


class GateMatrix(Strict):
    window_hours: int
    evaluations: Count
    registry_errors: Count
    gates: list[GateResults]
    deliverability: Deliverability


class WindowUse(Strict):
    window: Literal["hourly", "daily", "weekly", "pending"]
    used: Count
    ceiling: int
    percent: float
    at_limit: bool


class AccountUse(Strict):
    account_ref: Ref
    channel: str
    windows: list[WindowUse]


class RateLimits(Strict):
    accounts: list[AccountUse]
    next_cursor: str | None


class Probe(Strict):
    name: str
    result: Literal["UP", "DOWN", "UNKNOWN"]
    latency_ms: Annotated[float, Field(ge=0, allow_inf_nan=False)] | None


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


class SuppressionPage(Strict):
    scope: Literal["global", "tenant"]
    suppression_version: Count | None
    total: Count | None
    entries: list[SuppressionEntry]
    next_cursor: str | None
