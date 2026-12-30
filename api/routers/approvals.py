"""GET /approvals and POST /approvals/{ticket_id}/action."""
from __future__ import annotations

from fastapi import APIRouter

from ..deps import Operator, Reader, Services, checked, intent
from ..errors import ServiceUnavailable, guarded, need
from ..models.base import Ref
from ..schemas import TRIGGERS, ApprovalActionRequest, ApprovalActionResponse, ApprovalsResponse

router = APIRouter()


@router.get("/approvals", response_model=ApprovalsResponse)
def approvals(services: Services, _: Reader) -> ApprovalsResponse:
    return ApprovalsResponse(triggers=TRIGGERS, tickets=guarded(need(services.approvals).tickets))


@router.post("/approvals/{ticket_id}/action", response_model=ApprovalActionResponse)
def act(ticket_id: Ref, body: ApprovalActionRequest, services: Services, who: Operator) -> ApprovalActionResponse:
    asked = intent(who, f"APPROVAL_{body.action}", ticket_id, body.reason)
    token = body.review_token.get_secret_value() if body.review_token else None
    result = guarded(need(services.approvals).act, ticket_id, body.action, token, asked)
    if result.ticket_id != ticket_id or result.action != body.action:
        raise ServiceUnavailable("RECORD_MISMATCH")
    checked(result.audit, asked)
    return result
