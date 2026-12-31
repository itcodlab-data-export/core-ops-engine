"""X15: prove from the account's own Sent folder whether a stuck mail dispatch went out.

The planned Message-ID is derived from the UPE idempotency key, so the same job always looks for
the same id. A match counts only if In-Reply-To, the recipient HMAC and the send time agree too.
- match found                       -> PROVIDER_CONFIRMED_SENT (never retried)
- no match after the grace window   -> PROVIDER_CONFIRMED_ABSENT (safe to abort / release)
- no match yet                      -> RECONCILIATION_REQUIRED (look again later)
- probe error, timeout, odd answer,
  or an id match that disagrees     -> RECONCILIATION_REQUIRED + escalate to the human gate
The port is read-only; nothing here can send, move or delete mail.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from .verdict import ABSENT, REQUIRED, SENT, ReconciliationVerdict, VerdictSigner

DEFAULT_GRACE = timedelta(minutes=30)
CLOCK_SKEW = timedelta(minutes=5)
DOMAIN = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$")


def planned_message_id(idempotency_key: str, sending_domain: str) -> str:
    """Deterministic RFC 5322 Message-ID for one dispatch. The domain comes from config."""
    domain = sending_domain.strip().lower()
    if not idempotency_key or not DOMAIN.match(domain):
        raise ValueError("need an idempotency key and a sending domain")
    return f"<{hashlib.sha256(idempotency_key.encode()).hexdigest()[:32]}@{domain}>"


@dataclass(frozen=True)
class SentMessage:
    message_id: str
    in_reply_to: str | None
    recipient_hmac: str
    sent_at: datetime


class SentFolderPort(Protocol):
    def search(self, account_id: str, message_id: str, since: datetime, until: datetime) -> list[SentMessage]:
        """Read-only search of the account's Sent folder by Message-ID header."""


@dataclass(frozen=True)
class MailDispatch:
    job_id: str
    idempotency_key: str
    account_id: str
    sending_domain: str
    recipient_hmac: str
    dispatched_at: datetime
    in_reply_to: str | None = None


class MailReconciler:
    def __init__(self, port: SentFolderPort, signer: VerdictSigner, *, grace: timedelta = DEFAULT_GRACE) -> None:
        if grace <= timedelta(0):
            raise ValueError("grace window must be positive")
        self._port, self._signer, self._grace = port, signer, grace

    def _verdict(self, d: MailDispatch, status: str, reason: str, now: datetime, *, escalate: bool = False,
                 evidence: str | None = None) -> ReconciliationVerdict:
        return self._signer.make(job_id=d.job_id, idempotency_key=d.idempotency_key, channel="mail",
                                 provider="imap_sent_folder", status=status, reason=reason, escalate=escalate,
                                 checked_at=now, evidence=evidence)

    def reconcile(self, d: MailDispatch, now: datetime) -> ReconciliationVerdict:
        if now.tzinfo is None or d.dispatched_at.tzinfo is None:
            raise ValueError("timestamps need a timezone")
        mid = planned_message_id(d.idempotency_key, d.sending_domain)
        since, until = d.dispatched_at - CLOCK_SKEW, max(now, d.dispatched_at) + CLOCK_SKEW
        try:
            found = self._port.search(d.account_id, mid, since, until)
        except Exception as exc:  # timeout, auth, network: fail closed
            return self._verdict(d, REQUIRED, f"PROBE_FAILED:{type(exc).__name__}", now, escalate=True)
        if not isinstance(found, list) or not all(isinstance(m, SentMessage) for m in found):
            return self._verdict(d, REQUIRED, "PROBE_ANSWER_INVALID", now, escalate=True)
        same_id = [m for m in found if m.message_id.strip() == mid]
        good = [m for m in same_id if self._agrees(d, m, since, until)]
        if len(same_id) != len(good):
            return self._verdict(d, REQUIRED, "SENT_MATCH_DISAGREES", now, escalate=True)
        if len(good) > 1:
            return self._verdict(d, REQUIRED, "DUPLICATE_IN_SENT", now, escalate=True)
        if good:
            return self._verdict(d, SENT, "FOUND_IN_SENT", now, evidence=good[0].message_id)
        if now >= d.dispatched_at + self._grace:
            return self._verdict(d, ABSENT, "ABSENT_AFTER_GRACE", now)
        return self._verdict(d, REQUIRED, "WITHIN_GRACE_WINDOW", now)

    @staticmethod
    def _agrees(d: MailDispatch, m: SentMessage, since: datetime, until: datetime) -> bool:
        if m.recipient_hmac != d.recipient_hmac:
            return False
        if (m.in_reply_to or None) != (d.in_reply_to or None):
            return False
        return m.sent_at.tzinfo is not None and since <= m.sent_at <= until
