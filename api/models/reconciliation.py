"""Screen 3: audit trail and the reconciliation queue."""
from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field

from .base import AuditRecord, IdempotencyKey, Reason, Ref, Strict

ResolveAction = Literal["CONFIRM", "SAFE_ABORT"]
ProviderCheck = Literal["SENT", "NOT_SENT", "UNKNOWN"]
JobState = Literal["PENDING", "DISPATCHING", "ACCEPTED", "CONFIRMED", "UNKNOWN", "RECONCILIATION_REQUIRED", "ABORTED"]


class PolicyDecision(Strict):
    decision_id: int
    job_id: Ref
    decision: Literal["ALLOW", "DENY", "HOLD"]
    rule_triggered: str
    jurisdiction: str
    suppression_version: int | None
    decided_at: AwareDatetime


class LedgerEntry(Strict):
    entry_id: int
    job_id: Ref
    idempotency_key: IdempotencyKey
    from_state: Literal["NEW"] | JobState
    to_state: JobState
    fencing_token: int = Field(ge=0)
    reason: str
    recorded_at: AwareDatetime


class QueueItem(Strict):
    job_id: Ref
    idempotency_key: IdempotencyKey
    state: Literal["UNKNOWN", "RECONCILIATION_REQUIRED"]
    branch: Ref
    channel: Ref
    provider_check: ProviderCheck
    since: AwareDatetime


class ReconciliationResponse(Strict):
    policy_decisions: tuple[PolicyDecision, ...]
    execution_ledger: tuple[LedgerEntry, ...]
    queue: tuple[QueueItem, ...]


class DispatchRecord(Strict):
    """Current truth about one dispatched job, from the reconciliation port."""
    job_id: Ref
    idempotency_key: IdempotencyKey
    state: JobState
    resolution_audit: AuditRecord | None = None


class ResolveRequest(Strict):
    action: ResolveAction
    idempotency_key: IdempotencyKey
    reason: Reason = "operator reconciliation"


class ResolveResponse(Strict):
    job_id: Ref
    idempotency_key: IdempotencyKey
    state: Literal["CONFIRMED", "ABORTED"]
    replayed: bool
    audit: AuditRecord | None  # None only on a replay of a job the inbound loop resolved
