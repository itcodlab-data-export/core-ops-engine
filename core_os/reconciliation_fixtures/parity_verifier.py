"""Cross-contract parity: CORE-021 X15 inbound event <-> D5-MEGA verdict <-> control-plane resolve body.

Works on plain dicts (the wire shapes), so it checks the contracts without importing any of them.
Rules: same job and idempotency key everywhere; the event type matches the verdict status; the
operator action is the one the verdict's provider check allows (CONFIRM needs SENT, SAFE_ABORT
needs NOT_SENT); an unknown verdict allows no event and no action.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

IKEY = re.compile(r"^ik_[0-9a-f]{64}$")
STATUS_CHECK = {"PROVIDER_CONFIRMED_SENT": "SENT", "PROVIDER_CONFIRMED_ABSENT": "NOT_SENT",
                "RECONCILIATION_REQUIRED": "UNKNOWN"}
EVENT_FOR = {"SENT": "provider_sent", "NOT_SENT": "provider_not_sent"}
ACTION_NEEDS = {"CONFIRM": "SENT", "SAFE_ABORT": "NOT_SENT"}
EVENT_KEYS = {"event_id", "source", "event_ts", "type", "payload"}
VERDICT_KEYS = {"job_id", "idempotency_key", "channel", "provider", "status", "reason", "escalate", "checked_at",
                "evidence_ref", "signature"}
RESOLVE_KEYS = {"action", "idempotency_key", "reason"}


@dataclass(frozen=True)
class ParityReport:
    ok: bool
    problems: tuple[str, ...]


def _aware(value: object) -> bool:
    try:
        return datetime.fromisoformat(str(value)).tzinfo is not None
    except ValueError:
        return False


def verify_parity(verdict: dict, event: dict | None, resolve: dict | None) -> ParityReport:
    p: list[str] = []
    if set(verdict) != VERDICT_KEYS:
        p.append("VERDICT_SHAPE")
    check = STATUS_CHECK.get(verdict.get("status"))
    if check is None:
        p.append("VERDICT_STATUS_UNKNOWN")
    if not IKEY.match(str(verdict.get("idempotency_key", ""))):
        p.append("VERDICT_IKEY_PATTERN")
    if not verdict.get("signature"):
        p.append("VERDICT_UNSIGNED")
    if not _aware(verdict.get("checked_at")):
        p.append("VERDICT_TIME_NAIVE")
    if check == "UNKNOWN" and not verdict.get("escalate") and verdict.get("reason", "").startswith("PROBE_"):
        p.append("PROBE_FAILURE_NOT_ESCALATED")
    if event is not None:
        if set(event) - {"signature"} != EVENT_KEYS:
            p.append("EVENT_SHAPE")
        if event.get("source") != "provider_sent_check":
            p.append("EVENT_SOURCE")
        if event.get("type") != EVENT_FOR.get(check or ""):
            p.append("EVENT_TYPE_VS_VERDICT")
        if (event.get("payload") or {}).get("job_id") != verdict.get("job_id"):
            p.append("EVENT_JOB_MISMATCH")
        if not _aware(event.get("event_ts")):
            p.append("EVENT_TIME_NAIVE")
    elif check in EVENT_FOR:
        p.append("EVENT_MISSING")
    if resolve is not None:
        if set(resolve) != RESOLVE_KEYS:
            p.append("RESOLVE_SHAPE")
        if resolve.get("idempotency_key") != verdict.get("idempotency_key"):
            p.append("RESOLVE_IKEY_MISMATCH")
        if ACTION_NEEDS.get(resolve.get("action")) != check:
            p.append("RESOLVE_ACTION_NOT_ALLOWED")
        if not 3 <= len(str(resolve.get("reason", "")).strip()) <= 500:
            p.append("RESOLVE_REASON_LENGTH")
    return ParityReport(not p, tuple(p))
