"""Response models of the extended API. Strict: a field that is missing, extra or of the wrong type is a 503."""
from __future__ import annotations

from typing import Annotated, Generic, Literal, TypeVar

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

T = TypeVar("T")
Ref = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}$")]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^ik_[0-9a-f]{64}$")]
Count = Annotated[int, Field(ge=0)]


class Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class Envelope(Strict, Generic[T]):
    connected: bool
    code: str | None
    generated_at: AwareDatetime
    data: T | None


class Connection(Strict):
    connected: bool
    code: str | None


class StatusResponse(Strict):
    connections: dict[str, Connection]
    generated_at: AwareDatetime


class FileProblem(Strict):
    file: str
    key: str | None
    code: str


class ChannelFiles(Strict):
    channel: str
    status: Literal["VALID", "INVALID", "UNVERIFIED"]
    problems: list[FileProblem]


class ChannelValidation(Strict):
    validator_connected: bool
    required_files: list[str]
    channels: list[ChannelFiles]


class LadderStep(Strict):
    strike: int
    cooldown_hours: int | None


class AccountStrikes(Strict):
    account_ref: Ref
    channel: str
    state: Literal["CLEAR", "STRIKE_1", "STRIKE_2", "RETIRED_MANUAL_REVIEW"]
    strikes: Count
    cooldown_until: AwareDatetime | None
    remaining_s: Count | None
    clears_at: AwareDatetime | None


class StrikeLadder(Strict):
    ladder: list[LadderStep]
    accounts: list[AccountStrikes]
    next_cursor: str | None


class ReviewLinkData(Strict):
    ticket_id: Ref
    url: str = Field(repr=False)
    expires_at: AwareDatetime


class ResolveBody(Strict):
    action: Literal["CONFIRM", "SAFE_ABORT"]
    idempotency_key: IdempotencyKey
    reason: Reason = "operator reconciliation"


class Audit(Strict):
    audit_id: Ref
    action: str
    target: Ref
    actor: Ref
    role: Literal["ADMIN", "OPERATOR"]
    reason: str
    recorded_at: AwareDatetime


class ResolveResult(Strict):
    job_id: Ref
    idempotency_key: IdempotencyKey
    state: Literal["CONFIRMED", "ABORTED"]
    replayed: bool
    audit: Audit | None
