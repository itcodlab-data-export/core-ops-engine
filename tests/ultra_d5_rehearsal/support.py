"""Shared constants for the D5-ULTRA rehearsal suite (offline, deterministic)."""
from datetime import datetime, timedelta, timezone

from core_os.reconciliation_fixtures import SyntheticFactory
from core_os.swap_approval_gate import ApprovalQueue, build_ticket

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
H = timedelta(hours=1)
M = timedelta(minutes=1)
F = SyntheticFactory("d5-ultra")


DOM = "cold-a.example"
CANDS = {"standby-us1.example": "US", "standby-us2.example": "US", "standby-in.example": "IN",
         "cold-a.example": "US"}


def ticket(**over):
    args = dict(domain=DOM, region="US", reasons=["LISTED:surbl"], candidates=CANDS, requested_at=NOW)
    args.update(over)
    return build_ticket(**args)


def queued():
    q = ApprovalQueue()
    return q, q.enqueue(ticket())
