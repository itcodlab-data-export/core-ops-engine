"""Screen 2: gates, deliverability checks, safety lock, rollout waves, channel pause."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StrictBool, StringConstraints, model_validator

from .base import AuditRecord, ChannelName, Reason, Ref, Strict

CD_IDS = tuple(f"CD-{n:02d}" for n in range(1, 11))
CheckId = Annotated[str, StringConstraints(pattern=r"^CD-(0[1-9]|10)$")]


class GateLayer(Strict):
    layer_id: str
    name: str
    status: Literal["PROTECTIVE", "DECLINED"]


class Gate(Strict):
    gate: Literal[1, 2, 3, 4]
    name: str
    layers: tuple[GateLayer, ...]


class SafetyGuardStatus(Strict):
    status: Literal["MATCH", "SAFETY_LOCK_MISMATCH", "SAFETY_LOCK_UNREADABLE"]
    sha256: dict[str, str]


class GatePolicy(Strict):
    gates: tuple[Gate, ...] = Field(min_length=4, max_length=4)
    rate_limits: dict[str, int]
    safety_guard: SafetyGuardStatus


class DeliverabilityCheck(Strict):
    check_id: CheckId
    name: str | None = None
    status: Literal["PASS", "FAIL", "UNKNOWN"]
    checked_at: AwareDatetime | None = None


class RolloutWave(Strict):
    branch: Ref
    platform: Ref
    wave: Literal[2, 5, 15, 50]


class ChannelPauseState(Strict):
    channel: ChannelName
    paused: StrictBool
    reason: str | None = None
    since: AwareDatetime | None = None


class GateState(Strict):
    """Live part, from the gate-state port."""
    deliverability: tuple[DeliverabilityCheck, ...]
    rollout: tuple[RolloutWave, ...]
    channels: tuple[ChannelPauseState, ...]

    @model_validator(mode="after")
    def _one_result_per_check(self) -> "GateState":
        ids = [c.check_id for c in self.deliverability]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate deliverability check")
        return self


class GatesResponse(GatePolicy, GateState):
    pass


class ChannelPauseRequest(Strict):
    action: Literal["PAUSE", "RESUME"]
    reason: Reason


class ChannelPauseResponse(Strict):
    channel: ChannelName
    paused: bool
    audit: AuditRecord
