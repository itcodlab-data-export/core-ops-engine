"""GET /reconciliation and POST /reconciliation/{job_id}/resolve.

Repo rule: only a provider sent check resolves an unknown send. So the operator's choice is
accepted only when that check agrees with it; otherwise 409 and nothing changes.
"""
from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import APIRouter, Query

from ..deps import Operator, Reader, Services, checked, intent
from ..errors import Conflict, ServiceUnavailable, guarded, need
from ..models.base import Ref
from ..schemas import ReconciliationResponse, ResolveRequest, ResolveResponse

router = APIRouter()
OUTCOME = {"CONFIRM": ("CONFIRMED", "SENT"), "SAFE_ABORT": ("ABORTED", "NOT_SENT")}


@router.get("/reconciliation", response_model=ReconciliationResponse)
def reconciliation(services: Services, _: Reader,
                   limit: Annotated[int, Query(ge=1, le=200)] = 100) -> ReconciliationResponse:
    return guarded(need(services.reconciliation).read, limit)


@router.post("/reconciliation/{job_id}/resolve", response_model=ResolveResponse)
def resolve(job_id: Ref, body: ResolveRequest, services: Services, who: Operator) -> ResolveResponse:
    port = need(services.reconciliation)
    state, evidence = OUTCOME[body.action]
    record = guarded(port.find, job_id)
    if record.job_id != job_id:
        raise ServiceUnavailable("RECORD_MISMATCH")
    if not hmac.compare_digest(record.idempotency_key, body.idempotency_key):
        raise Conflict("IDEMPOTENCY_KEY_MISMATCH")
    if record.state == state:  # same request again: same answer, no second write
        return ResolveResponse(job_id=job_id, idempotency_key=body.idempotency_key, state=state, replayed=True,
                               audit=record.resolution_audit)
    if record.state in ("CONFIRMED", "ABORTED"):
        raise Conflict("ALREADY_RESOLVED")
    if record.state != "RECONCILIATION_REQUIRED":
        raise Conflict("NOT_RECONCILABLE")
    check = guarded(port.provider_check, job_id, body.idempotency_key)
    if check != evidence:
        raise Conflict("PROVIDER_CHECK_DISAGREES" if check in ("SENT", "NOT_SENT") else "PROVIDER_CHECK_REQUIRED")
    asked = intent(who, f"RECONCILE_{body.action}", job_id, body.reason)
    audit = checked(guarded(port.resolve, job_id, body.idempotency_key, state, asked), asked)
    return ResolveResponse(job_id=job_id, idempotency_key=body.idempotency_key, state=state, replayed=False,
                           audit=audit)
