"""Strict inbound order (SD21 + OS2 + X17). The first step that matches decides:

  1. bounce / DSN parser: status 5.x.x -> hard suppress; 4.x.x -> 3-strike backoff
     (+4 h, +24 h, +72 h), a 4th soft bounce suppresses
  2. own-sender self-ignore: mail from one of our own sending addresses is ignored (loop guard)
  3. promo / newsletter drop gate (list and bulk-mail headers, not a reply to our thread)
  4. cross-domain referral matcher: the FULL body quotes one of our Message-IDs or subjects but
     the sender's domain differs from the prospect's (a colleague forwarded it)
  otherwise -> the message goes on to the human / bot classifier
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Mapping

SOFT_BACKOFF = (timedelta(hours=4), timedelta(hours=24), timedelta(hours=72))
BOUNCE_HARD, BOUNCE_SOFT, IGNORE_OWN, DROP_PROMO, REFERRAL, CLASSIFY = (
    "BOUNCE_HARD", "BOUNCE_SOFT", "IGNORE_OWN", "DROP_PROMO", "REFERRAL", "CLASSIFY")
_STATUS = re.compile(r"(?im)^\s*Status:\s*([245])\.(\d{1,3})\.(\d{1,3})\b")
_SMTP_CODE = re.compile(r"(?m)^\s*([45])\d\d[ -]([45])\.\d{1,3}\.\d{1,3}\b")
_DSN_FROM = re.compile(r"(?i)(mailer-daemon|postmaster)@")
_ESP = re.compile(r"(?i)^x-(mailchimp|mc-user|campaign|sg-eid|sfmc|mailgun-tag|hubspot|ems|newsletter)")
_MSGID = re.compile(r"<[^<>@\s]+@[^<>@\s]+>")


@dataclass(frozen=True)
class Outbound:
    prospect_id: str
    message_id: str
    subject: str
    recipient_domain: str


@dataclass(frozen=True)
class Decision:
    step: int
    action: str
    detail: Mapping[str, object] = field(default_factory=dict)


def _h(headers: Mapping[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _domain(addr: str) -> str:
    m = re.search(r"@([A-Za-z0-9.\-]+)", addr or "")
    return m.group(1).lower().rstrip(".") if m else ""


def dsn_status(headers: Mapping[str, str], body: str) -> str | None:
    """'5.1.1'-style status of a delivery status notification, or None if it is not a DSN."""
    h = _h(headers)
    is_dsn = "delivery-status" in h.get("content-type", "").lower() or bool(_DSN_FROM.search(h.get("from", "")))
    if not is_dsn:
        return None
    m = _STATUS.search(body or "")
    if m:
        return ".".join(m.groups())
    m = _SMTP_CODE.search(body or "")
    return f"{m.group(2)}.0.0" if m else "5.0.0"  # a DSN we cannot read is treated as permanent


class InboundGate:
    def __init__(self, own_senders: set[str], outbound: list[Outbound]) -> None:
        self.own = {s.lower() for s in own_senders}
        self.outbound = list(outbound)
        self.strikes: dict[str, int] = {}
        self.next_eligible: dict[str, datetime] = {}
        self.suppressed: set[str] = set()

    def _bounce(self, contact: str, status: str, now: datetime) -> Decision:
        if status.startswith("5"):
            self.suppressed.add(contact)
            return Decision(1, BOUNCE_HARD, {"status": status, "suppressed": True})
        n = self.strikes.get(contact, 0) + 1
        self.strikes[contact] = n
        if n > len(SOFT_BACKOFF):
            self.suppressed.add(contact)
            return Decision(1, BOUNCE_HARD, {"status": status, "suppressed": True, "strikes": n})
        self.next_eligible[contact] = now + SOFT_BACKOFF[n - 1]
        return Decision(1, BOUNCE_SOFT, {"status": status, "strikes": n, "retry_at": self.next_eligible[contact]})

    def _ours(self, h: dict[str, str]) -> set[str]:
        ids = set(_MSGID.findall(h.get("in-reply-to", "") + " " + h.get("references", "")))
        return ids & {o.message_id for o in self.outbound}

    def decide(self, headers: Mapping[str, str], full_body: str, *, bounced_contact: str = "",
               now: datetime) -> Decision:
        h = _h(headers)
        status = dsn_status(headers, full_body)                                  # step 1
        if status is not None and status[0] in "45":
            if not bounced_contact:
                return Decision(1, BOUNCE_HARD, {"status": status, "suppressed": False, "unmatched": True})
            return self._bounce(bounced_contact, status, now)
        sender = re.sub(r".*<([^>]+)>.*", r"\1", h.get("from", "")).strip().lower()
        if sender in self.own:                                                   # step 2
            return Decision(2, IGNORE_OWN)
        bulk = h.get("precedence", "").lower() in ("bulk", "list", "junk") or "list-id" in h or \
            any(_ESP.match(k) for k in h) or ("list-unsubscribe" in h and "auto-submitted" not in h)
        if bulk and not self._ours(h):                                           # step 3
            return Decision(3, DROP_PROMO)
        sender_domain = _domain(sender)                                          # step 4
        for o in self.outbound:
            if (o.message_id in full_body or (o.subject and o.subject in full_body)) \
                    and sender_domain and sender_domain != o.recipient_domain.lower():
                return Decision(4, REFERRAL, {"prospect_id": o.prospect_id, "from_domain": sender_domain})
        return Decision(5, CLASSIFY)
