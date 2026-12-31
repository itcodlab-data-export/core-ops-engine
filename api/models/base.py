"""Shared model base and field types."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

# Free text for the audit trail. Refused: NUL (PostgreSQL cannot store it), every other control character, line
# separators and direction overrides, which could fake or hide log lines.
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500,
                                          pattern=r"^[^\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+$")]
ChannelName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")]
# Opaque reference or HMAC. Addresses do not fit, so contact data cannot slip in.
Ref = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}$")]
IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^ik_[0-9a-f]{64}$")]
Percent = Annotated[float, Field(ge=0, allow_inf_nan=False)]
AuditAction = Literal["KILL_SWITCH_ON", "KILL_SWITCH_OFF", "CHANNEL_PAUSE", "CHANNEL_RESUME", "RECONCILE_CONFIRM",
                      "RECONCILE_SAFE_ABORT", "APPROVAL_REQUEST_TOKEN", "APPROVAL_APPROVE",
                      "APPROVAL_ABORT_RELEASE_LOCKS", "ONBOARDING_START"]


class Strict(BaseModel):
    """Immutable, no unknown fields, and re-checked on the way out even when already a model."""
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always",
                              hide_input_in_errors=True)


class AuditIntent(Strict):
    """What the API asks a port to record, in the same transaction as the change."""
    action: AuditAction
    target: Ref
    actor: Ref
    role: Literal["ADMIN", "OPERATOR"]
    reason: Reason


class AuditRecord(AuditIntent):
    audit_id: Ref
    recorded_at: AwareDatetime
