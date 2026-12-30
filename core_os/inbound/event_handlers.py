"""Handlers for the six inbound event classes. Each works on a staged copy of InboundState and
appends outbox drafts; nothing here touches the live state (event_processor commits)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from ..errors import InboundRejected
from .transactional_outbox import Draft

REPLY, OPT_OUT, HARD, SOFT = "REPLY", "OPT_OUT", "HARD_BOUNCE_5XX", "SOFT_BOUNCE_4XX"
SECURITY, RECONCILED = "SECURITY_ALERT", "PROVIDER_SENT_RECONCILED"
ALLOWED_SOURCES: dict[str, frozenset[str]] = {
    REPLY: frozenset({"mail_provider", "social_provider"}),
    OPT_OUT: frozenset({"mail_provider", "social_provider", "website_form", "operator"}),
    HARD: frozenset({"mail_provider"}),
    SOFT: frozenset({"mail_provider"}),
    SECURITY: frozenset({"mail_provider", "social_provider", "operator"}),
    RECONCILED: frozenset({"provider_sent_check"}),
}
SOFT_BOUNCE_BACKOFF = (timedelta(hours=4), timedelta(hours=24), timedelta(hours=72))
MAX_FUTURE_SKEW = timedelta(minutes=5)
MAX_AGE = timedelta(days=7)
UNRESOLVED = frozenset({"UNKNOWN", "RECONCILIATION_REQUIRED"})
_HMAC_HEX = re.compile(r"^[0-9a-f]{64}$")



@dataclass
class InboundState:
    seen_events: set[str] = field(default_factory=set)
    suppressed: dict[str, str] = field(default_factory=dict)
    suppression_version: int = 0
    soft_strikes: dict[str, int] = field(default_factory=dict)
    next_eligible_at: dict[str, datetime] = field(default_factory=dict)
    stopped_sequences: set[str] = field(default_factory=set)
    held_accounts: set[str] = field(default_factory=set)
    executions: dict[str, str] = field(default_factory=dict)


def _need(p: Mapping[str, Any], key: str) -> str:
    v = p.get(key)
    if not isinstance(v, str) or not v:
        raise InboundRejected(f"payload.{key} missing")
    return v


def _contact(p: Mapping[str, Any]) -> str:
    c = _need(p, "contact_hmac")
    if not _HMAC_HEX.match(c):
        raise InboundRejected("payload.contact_hmac must be a 64-hex HMAC")
    return c


def _suppress(s: InboundState, drafts: list[Draft], contact: str, reason: str) -> bool:
    if contact in s.suppressed:
        return False
    s.suppressed[contact] = reason
    s.suppression_version += 1
    drafts.append(Draft("suppression_push", {"contact_hmac": contact, "reason": reason,
                                             "suppression_version": s.suppression_version},
                        f"suppress:{contact}"))
    return True


def _release(drafts: list[Draft], contact: str, eid: str) -> None:
    drafts.append(Draft("prospect_lock_release", {"contact_hmac": contact}, f"lock:{eid}"))


def _reply(s, drafts, p, ts, eid):
    c = _contact(p)
    s.stopped_sequences.add(c)
    drafts.append(Draft("sequence_stop", {"contact_hmac": c}, f"stop:{c}"))
    new = _suppress(s, drafts, c, "REPLIED")
    _release(drafts, c, eid)
    return "suppressed" if new else "already_suppressed"


def _opt_out(s, drafts, p, ts, eid):
    c = _contact(p)
    new = _suppress(s, drafts, c, "OPT_OUT")
    _release(drafts, c, eid)
    return "suppressed" if new else "already_suppressed"


def _hard(s, drafts, p, ts, eid):
    return "suppressed" if _suppress(s, drafts, _contact(p), "HARD_BOUNCE") else "already_suppressed"


def _soft(s, drafts, p, ts, eid):
    c = _contact(p)
    if c in s.suppressed:
        return "already_suppressed"
    strike = s.soft_strikes.get(c, 0) + 1
    s.soft_strikes[c] = strike
    if strike > len(SOFT_BOUNCE_BACKOFF):
        _suppress(s, drafts, c, "SOFT_BOUNCE_EXHAUSTED")
        return "suppressed"
    until = ts.astimezone(timezone.utc) + SOFT_BOUNCE_BACKOFF[strike - 1]
    s.next_eligible_at[c] = max(until, s.next_eligible_at.get(c, until))
    return f"soft_bounce_strike_{strike}"


def _security(s, drafts, p, ts, eid):
    acct = _need(p, "account_id")
    if acct in s.held_accounts:
        return "already_held"
    s.held_accounts.add(acct)
    drafts.append(Draft("account_hold", {"account_id": acct}, f"hold:{acct}"))
    return "account_held"


def _reconciled(s, drafts, p, ts, eid):
    exec_id, sent = _need(p, "execution_id"), p.get("sent")
    if not isinstance(sent, bool):
        raise InboundRejected("payload.sent must be true or false")
    current, target = s.executions.get(exec_id), "SENT_CONFIRMED" if sent else "NOT_SENT"
    if current is None:
        raise InboundRejected("unknown execution")
    if current == target:
        return "already_resolved"
    if current not in UNRESOLVED:
        raise InboundRejected("execution already resolved differently")
    s.executions[exec_id] = target
    drafts.append(Draft("execution_reconciled", {"execution_id": exec_id, "state": target}, f"recon:{exec_id}"))
    return f"reconciled_{target.lower()}"


HANDLERS = {REPLY: _reply, OPT_OUT: _opt_out, HARD: _hard, SOFT: _soft, SECURITY: _security,
             RECONCILED: _reconciled}
