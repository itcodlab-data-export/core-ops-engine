"""Screen 4: human approval tickets. Names match the CORE-019 HITL gate."""
from __future__ import annotations

from typing import Annotated, Literal, get_args

from pydantic import AwareDatetime, Field, SecretStr, model_validator

from .base import AuditRecord, Reason, Ref, Strict

Trigger = Literal["MANUAL_AUTH_RECONSENT", "TWO_FACTOR_OWNER_VERIFY", "COMPLIANCE_REVIEW_HOLD",
                  "UNKNOWN_SEND_RECONCILIATION", "CONSENT_CONFLICT", "ACCOUNT_OWNERSHIP_MISMATCH",
                  "REPEATED_SECURITY_FAILURES"]
TRIGGERS: tuple[str, ...] = get_args(Trigger)
TicketState = Literal["OPEN", "IN_REVIEW", "APPROVED", "ABORTED", "EXPIRED_AUTO_ABORT"]
ApprovalAction = Literal["REQUEST_TOKEN", "APPROVE", "ABORT_RELEASE_LOCKS"]
STATE_AFTER: dict[str, str] = {"REQUEST_TOKEN": "IN_REVIEW", "APPROVE": "APPROVED",
                               "ABORT_RELEASE_LOCKS": "ABORTED"}


class Ticket(Strict):
    ticket_id: Ref
    trigger: Trigger
    state: TicketState
    subject_ref: Ref
    opened_at: AwareDatetime
    deadline: AwareDatetime
    reviewer: Ref | None = None


class ApprovalsResponse(Strict):
    triggers: tuple[Trigger, ...]
    tickets: tuple[Ticket, ...]


class ApprovalActionRequest(Strict):
    action: ApprovalAction
    review_token: Annotated[SecretStr, Field(min_length=16, max_length=512)] | None = None
    reason: Reason = "operator decision"

    @model_validator(mode="after")
    def _token_only_for_approve(self) -> "ApprovalActionRequest":
        if (self.action == "APPROVE") != (self.review_token is not None):
            raise ValueError("review_token is required for APPROVE and only for APPROVE")
        return self


class ApprovalActionResponse(Strict):
    ticket_id: Ref
    action: ApprovalAction
    state: TicketState
    review_token: str | None = Field(default=None, repr=False)  # one-time, REQUEST_TOKEN only
    locks_released: bool | None = None  # ABORT_RELEASE_LOCKS only; False = release is being retried
    audit: AuditRecord

    @model_validator(mode="after")
    def _fits_action(self) -> "ApprovalActionResponse":
        if (self.state != STATE_AFTER[self.action]
                or (self.review_token is not None) != (self.action == "REQUEST_TOKEN")
                or (self.locks_released is not None) != (self.action == "ABORT_RELEASE_LOCKS")):
            raise ValueError("result does not fit the action")
        return self
