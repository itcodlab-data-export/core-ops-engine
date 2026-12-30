"""A10: inbound website form / calendar booking webhook -> one atomic suppression bundle.

A person who writes to us or books a call must never get a cold sequence afterwards. One webhook
yields, all-or-nothing:
  - a signed inbound event (type a10_lead, source website_a10) for InboundProcessor, which
    suppresses the contact and records the lead as INELIGIBLE,
  - a sequence-cancel signal for every active sequence on that prospect,
  - a domain-suppression signal ONLY for company domains. Freemail domains (gmail.com etc.) are
    skipped, or one form fill would suppress every user of that provider.
The webhook itself is verified with A10_WEBHOOK_SECRET (env) before anything is built.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from .. import compliance
from ..errors import InboundRejected
from ..inbound import sign
from .base import AdapterConfigError, AdapterError, contact_hmac, email_domain, hmac_hex

SECRET_ENV = "A10_WEBHOOK_SECRET"
KINDS = {"website_form", "calendar_booking"}
FREEMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.co.uk", "ymail.com", "outlook.com",
    "hotmail.com", "hotmail.co.uk", "live.com", "msn.com", "icloud.com", "me.com", "mac.com", "aol.com",
    "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.de", "mail.com", "zoho.com", "zohomail.com",
    "yandex.com", "yandex.ru", "rediffmail.com", "tutanota.com", "fastmail.com", "hey.com",
})


def is_freemail(domain: str) -> bool:
    return domain.strip().lower().rstrip(".") in FREEMAIL_DOMAINS


@dataclass(frozen=True)
class SuppressionBundle:
    inbound_event: dict[str, Any]
    sequence_cancel: dict[str, Any]
    domain_suppression: dict[str, Any] | None
    skipped: list[str] = field(default_factory=list)


class InboundWebAdapter:
    def __init__(self, webhook_secret: bytes, inbound_signing_key: bytes, hmac_key: bytes) -> None:
        if len(webhook_secret) < 32 or len(inbound_signing_key) < 32 or len(hmac_key) < 32:
            raise AdapterConfigError("A10 secrets and keys must be at least 32 bytes")
        self._secret, self._sign_key, self._hkey = webhook_secret, inbound_signing_key, hmac_key

    @classmethod
    def from_env(cls, inbound_signing_key: bytes, hmac_key: bytes,
                 env: Mapping[str, str] | None = None) -> "InboundWebAdapter":
        env = os.environ if env is None else env
        secret = (env.get(SECRET_ENV) or "").encode()
        if not secret:
            raise AdapterConfigError(f"{SECRET_ENV} must be set")
        return cls(secret, inbound_signing_key, hmac_key)

    def __repr__(self) -> str:
        return "InboundWebAdapter(secrets=[REDACTED])"

    def verify(self, raw_body: bytes, signature: str) -> Mapping[str, Any]:
        want = hmac.new(self._secret, raw_body, hashlib.sha256).hexdigest()
        if not isinstance(signature, str) or not hmac.compare_digest(signature.removeprefix("sha256="), want):
            raise InboundRejected("A10 webhook signature invalid")
        try:
            data = json.loads(raw_body)
        except ValueError:
            raise InboundRejected("A10 webhook body is not JSON") from None
        if not isinstance(data, dict):
            raise InboundRejected("A10 webhook body must be an object")
        return data

    def handle(self, raw_body: bytes, signature: str, *, now: datetime | None = None) -> SuppressionBundle:
        """Verify, then build every output before returning any of them (atomic)."""
        data = self.verify(raw_body, signature)
        kind, email, sub_id = data.get("kind"), data.get("email"), data.get("submission_id")
        if kind not in KINDS:
            raise InboundRejected(f"unknown A10 kind {kind!r}")
        if not isinstance(sub_id, str) or not sub_id.strip():
            raise InboundRejected("submission_id missing")
        if not isinstance(email, str):
            raise InboundRejected("email missing")
        try:
            domain = email_domain(email)
        except AdapterError:
            raise InboundRejected("email malformed") from None
        c_hmac = contact_hmac(self._hkey, email)
        prospect = "pk_" + hmac_hex(self._hkey, f"prospect|{email.strip().lower()}")[:40]
        ts = (now or datetime.now(timezone.utc)).isoformat()
        event = {"event_id": f"a10:{hmac_hex(self._hkey, sub_id)[:32]}", "source": "website_a10", "event_ts": ts,
                 "type": "a10_lead", "payload": {"prospect_key": prospect, "contact_hmac": c_hmac,
                                                 "jurisdiction": compliance.normalize(data.get("jurisdiction"))}}
        event["signature"] = sign(event, self._sign_key)
        cancel = {"type": "sequence_cancel", "scope": "all_active", "prospect_key": prospect,
                  "contact_hmac": c_hmac, "reason": f"A10_{kind.upper()}", "event_ts": ts}
        skipped: list[str] = []
        domain_sup: dict[str, Any] | None = None
        if is_freemail(domain):
            skipped.append("DOMAIN_SUPPRESSION_SKIPPED_FREEMAIL")
        else:
            domain_sup = {"type": "domain_suppression", "domain_hmac": hmac_hex(self._hkey, domain),
                          "reason": f"A10_{kind.upper()}", "event_ts": ts}
        return SuppressionBundle(event, cancel, domain_sup, skipped)
