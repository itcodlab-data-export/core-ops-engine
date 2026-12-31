"""Official-API outbox / post reconciliation (Meta, X, LinkedIn official APIs only).

Every official post or message is created with client_reference = the UPE idempotency key, so the
provider's own outbox can say whether the job's object exists. Read-only: nothing is re-posted.
- exactly one published object      -> PROVIDER_CONFIRMED_SENT
- final failure, or nothing found
  after the grace window            -> PROVIDER_CONFIRMED_ABSENT
- pending / not found yet           -> RECONCILIATION_REQUIRED
- port error, odd answer, duplicate
  objects or mixed states           -> RECONCILIATION_REQUIRED + escalate to the human gate
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from .verdict import ABSENT, REQUIRED, SENT, ReconciliationVerdict, VerdictSigner

OFFICIAL_PROVIDERS = frozenset({"meta_official_api", "x_official_api", "linkedin_official_api"})
PUBLISHED = {"published", "sent", "delivered"}
FINAL_FAILED = {"failed", "rejected"}
PENDING = {"pending", "processing", "scheduled"}
DEFAULT_GRACE = timedelta(minutes=30)


@dataclass(frozen=True)
class OutboxItem:
    client_reference: str
    provider_object_id: str
    status: str


class OutboxPort(Protocol):
    def lookup(self, provider: str, client_reference: str) -> list[OutboxItem]:
        """Read-only lookup of objects the account created with this client reference."""


@dataclass(frozen=True)
class ApiDispatch:
    job_id: str
    idempotency_key: str
    provider: str
    channel: str
    dispatched_at: datetime


class ApiReconciler:
    def __init__(self, port: OutboxPort, signer: VerdictSigner, *, grace: timedelta = DEFAULT_GRACE) -> None:
        if grace <= timedelta(0):
            raise ValueError("grace window must be positive")
        self._port, self._signer, self._grace = port, signer, grace

    def _verdict(self, d: ApiDispatch, status: str, reason: str, now: datetime, *, escalate: bool = False,
                 evidence: str | None = None) -> ReconciliationVerdict:
        return self._signer.make(job_id=d.job_id, idempotency_key=d.idempotency_key, channel=d.channel,
                                 provider=d.provider, status=status, reason=reason, escalate=escalate,
                                 checked_at=now, evidence=evidence)

    def reconcile(self, d: ApiDispatch, now: datetime) -> ReconciliationVerdict:
        if d.provider not in OFFICIAL_PROVIDERS:
            raise ValueError(f"{d.provider} is not an official-API provider")
        if now.tzinfo is None or d.dispatched_at.tzinfo is None:
            raise ValueError("timestamps need a timezone")
        try:
            items = self._port.lookup(d.provider, d.idempotency_key)
        except Exception as exc:  # fail closed
            return self._verdict(d, REQUIRED, f"PROBE_FAILED:{type(exc).__name__}", now, escalate=True)
        if not isinstance(items, list) or not all(isinstance(i, OutboxItem) for i in items):
            return self._verdict(d, REQUIRED, "PROBE_ANSWER_INVALID", now, escalate=True)
        if any(i.client_reference != d.idempotency_key for i in items):
            return self._verdict(d, REQUIRED, "CLIENT_REFERENCE_MISMATCH", now, escalate=True)
        states = {i.status.lower() for i in items}
        unknown = states - PUBLISHED - FINAL_FAILED - PENDING
        if unknown:
            return self._verdict(d, REQUIRED, "PROVIDER_STATUS_UNKNOWN", now, escalate=True)
        published = [i for i in items if i.status.lower() in PUBLISHED]
        if len(published) > 1:
            return self._verdict(d, REQUIRED, "DUPLICATE_OBJECTS", now, escalate=True)
        if published and len(items) > 1:
            return self._verdict(d, REQUIRED, "MIXED_PROVIDER_STATES", now, escalate=True)
        if published:
            return self._verdict(d, SENT, "PUBLISHED", now, evidence=published[0].provider_object_id)
        if states & PENDING:
            return self._verdict(d, REQUIRED, "PROVIDER_PENDING", now)
        if states and states <= FINAL_FAILED:
            return self._verdict(d, ABSENT, "PROVIDER_FINAL_FAILURE", now)
        if now >= d.dispatched_at + self._grace:
            return self._verdict(d, ABSENT, "ABSENT_AFTER_GRACE", now)
        return self._verdict(d, REQUIRED, "WITHIN_GRACE_WINDOW", now)
