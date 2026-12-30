"""Security sentinel for authorized mailboxes (human in the loop).

Input: (account_id, sender_domain, subject, received_at) tuples already fetched by an authorised
reader of the account's own mailbox. No mailbox access happens here.
Output for a provider security / sign-in alert:
  - a NEEDS_HUMAN_VERIFY trigger for the operator (zero PII: no subject, sender or address),
  - an account_security_alert inbound event, so the shield holds the account (SH-52).
Nothing is auto-handled: verification codes and links are never read, kept or returned.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

from ..inbound import sign
from .base import AdapterError

ALERT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ACCOUNT_LOCKED", re.compile(r"(?i)\b(account|mailbox)\b.*\b(locked|suspended|disabled|restricted)\b")),
    ("PASSWORD_CHANGED", re.compile(r"(?i)\bpassword\b.*\b(changed|reset)\b")),
    ("VERIFY_IDENTITY", re.compile(r"(?i)\b(verify (it'?s|that it'?s) you|confirm your identity|verification "
                                   r"(code|required)|2-step verification|two-factor)\b")),
    ("NEW_SIGN_IN", re.compile(r"(?i)\b(new|unusual|suspicious|blocked)\b.*\b(sign[- ]?in|login|log[- ]in)\b")),
    ("SECURITY_ALERT", re.compile(r"(?i)\b(critical )?security (alert|notice|warning)\b|\bunusual activity\b")),
)
# Only alerts that claim to come from the mailbox's own provider count; anyone can write a scary subject.
PROVIDER_DOMAINS = {"google": {"accounts.google.com", "google.com"},
                    "microsoft": {"accountprotection.microsoft.com", "microsoft.com"},
                    "zoho": {"zoho.com", "zohomail.com"}, "yahoo": {"yahoo.com"}}


@dataclass(frozen=True)
class SecurityTrigger:
    trigger: str  # always NEEDS_HUMAN_VERIFY
    account_id: str
    provider: str
    category: str
    alert_id: str
    received_at: str
    inbound_event: dict[str, Any]


def classify(subject: str) -> str | None:
    for category, pat in ALERT_PATTERNS:
        if pat.search(subject or ""):
            return category
    return None


class SecurityImapMonitor:
    def __init__(self, authorized: dict[str, str], inbound_signing_key: bytes) -> None:
        """authorized: account_id -> provider key in PROVIDER_DOMAINS."""
        if len(inbound_signing_key) < 32:
            raise AdapterError("inbound signing key must be at least 32 bytes")
        bad = {p for p in authorized.values() if p not in PROVIDER_DOMAINS}
        if bad:
            raise AdapterError(f"unknown provider(s): {','.join(sorted(bad))}")
        self._auth, self._key = dict(authorized), inbound_signing_key

    def __repr__(self) -> str:
        return f"SecurityImapMonitor(accounts={len(self._auth)}, key=[REDACTED])"

    def scan(self, messages: Iterable[tuple[str, str, str, datetime]]) -> list[SecurityTrigger]:
        out: list[SecurityTrigger] = []
        for account_id, sender_domain, subject, received_at in messages:
            provider = self._auth.get(account_id)
            if provider is None:
                continue  # not an authorized mailbox: ignore entirely
            sender = (sender_domain or "").strip().lower().rstrip(".")
            if not any(sender == d or sender.endswith("." + d) for d in PROVIDER_DOMAINS[provider]):
                continue
            category = classify(subject)
            if category is None:
                continue
            if received_at.tzinfo is None:
                raise AdapterError("received_at needs a timezone")
            ts = received_at.isoformat()
            alert_id = hashlib.sha256(f"{account_id}|{category}|{ts}".encode()).hexdigest()[:24]
            event = {"event_id": f"sec:{alert_id}", "source": "mail_provider", "event_ts": ts,
                     "type": "account_security_alert", "payload": {"account_id": account_id, "category": category}}
            event["signature"] = sign(event, self._key)
            out.append(SecurityTrigger("NEEDS_HUMAN_VERIFY", account_id, provider, category, alert_id, ts, event))
        return out
