"""Strict contracts of the seven extended feeds. Unknown, missing or wrongly typed fields are refused.

Not connected is a full answer of its own: no data and a reason. Data with a reason, or neither, is refused.
ADDITIONS lists the only fields that core_os/extended_telemetry may add to what core_os/control_bridge sends.
"""
from __future__ import annotations

from typing import Annotated, Generic, Literal, TypeVar

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

T = TypeVar("T")
Count = Annotated[int, Field(ge=0)]
Percent = Annotated[float, Field(ge=0, allow_inf_nan=False)]
Ref = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}$")]
StrikeState = Literal["CLEAR", "STRIKE_1", "STRIKE_2", "RETIRED_MANUAL_REVIEW"]
Result = Literal["PASS", "FAIL", "UNKNOWN"]
ADDITIONS = frozenset({"channelValidation.data.channels[].frozen", "strikes.data.accounts[].regions"})


class Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)


class Envelope(Strict, Generic[T]):
    connected: bool
    code: str | None
    generated_at: AwareDatetime
    data: T | None

    @model_validator(mode="after")
    def _all_or_nothing(self) -> "Envelope[T]":
        if self.connected != (self.data is not None) or self.connected != (self.code is None):
            raise ValueError("connected needs data and no code, not connected needs a code and no data")
        return self


class FileProblem(Strict):
    file: str
    key: str | None
    code: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{2,63}$")]


class ChannelFiles(Strict):
    channel: str
    status: Literal["VALID", "INVALID", "UNVERIFIED"]
    frozen: bool
    problems: list[FileProblem]

    @model_validator(mode="after")
    def _frozen_unless_valid(self) -> "ChannelFiles":
        if self.frozen != (self.status != "VALID") or (self.status == "INVALID") != bool(self.problems):
            raise ValueError("status, frozen and problems disagree")
        return self


class ChannelValidation(Strict):
    validator_connected: bool
    required_files: list[str]
    channels: list[ChannelFiles]


class LadderStep(Strict):
    strike: Count
    cooldown_hours: Count | None


class RegionStrikes(Strict):
    region: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2,7}$")]
    state: StrikeState
    strikes: Count
    cooldown_until: AwareDatetime | None
    remaining_s: Count | None


class AccountStrikes(Strict):
    account_ref: Ref
    channel: str
    state: StrikeState
    strikes: Count
    cooldown_until: AwareDatetime | None
    remaining_s: Count | None
    clears_at: AwareDatetime | None
    regions: list[RegionStrikes]


class Strikes(Strict):
    ladder: list[LadderStep]
    accounts: list[AccountStrikes]
    next_cursor: str | None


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


class CheckResult(Strict):
    check_id: Annotated[str, StringConstraints(pattern=r"^CD-(0[1-9]|10)$")]
    name: str | None
    result: Result
    checked_at: AwareDatetime | None


class Deliverability(Strict):
    connected: bool
    code: str | None
    checks: Annotated[list[CheckResult], Field(min_length=10, max_length=10)]
