"""Signed reconciliation verdicts and the CONFIRM / SAFE_ABORT evidence rule."""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from typing import Any, Callable, Iterable

SENT = "PROVIDER_CONFIRMED_SENT"
ABSENT = "PROVIDER_CONFIRMED_ABSENT"
REQUIRED = "RECONCILIATION_REQUIRED"
PROVIDER_CHECK = {SENT: "SENT", ABSENT: "NOT_SENT", REQUIRED: "UNKNOWN"}
ACTION_NEEDS = {"CONFIRM": "SENT", "SAFE_ABORT": "NOT_SENT"}


@dataclass(frozen=True)
class ReconciliationVerdict:
    job_id: str
    idempotency_key: str
    channel: str
    provider: str
    status: str
    reason: str
    escalate: bool  # True = goes to the human approval gate
    checked_at: str
    evidence_ref: str | None = None  # hash of the matched provider object, never its content
    signature: str = ""

    @property
    def provider_check(self) -> str:
        return PROVIDER_CHECK[self.status]

    def allows(self, action: str) -> bool:
        """The provider-match precondition: CONFIRM needs SENT, SAFE_ABORT needs NOT_SENT."""
        return ACTION_NEEDS.get(action) == self.provider_check

    def to_inbound_event(self) -> dict[str, Any] | None:
        """Unsigned event for core_os.inbound (sign with inbound.sign), or None while unknown."""
        etype = {SENT: "provider_sent", ABSENT: "provider_not_sent"}.get(self.status)
        if etype is None:
            return None
        return {"event_id": f"recon:{self.signature[:32]}", "source": "provider_sent_check",
                "event_ts": self.checked_at, "type": etype, "payload": {"job_id": self.job_id}}

    def body(self) -> bytes:
        data = asdict(self)
        data.pop("signature")
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


class VerdictSigner:
    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("verdict signing key must be at least 32 bytes")
        self._key = key

    def __repr__(self) -> str:
        return "VerdictSigner(key=[REDACTED])"

    def make(self, *, job_id: str, idempotency_key: str, channel: str, provider: str, status: str, reason: str,
             escalate: bool, checked_at: datetime, evidence: str | None = None) -> ReconciliationVerdict:
        if status not in PROVIDER_CHECK:
            raise ValueError(f"unknown status {status}")
        if checked_at.tzinfo is None:
            raise ValueError("checked_at needs a timezone")
        ref = hashlib.sha256(evidence.encode()).hexdigest()[:24] if evidence else None
        v = ReconciliationVerdict(job_id, idempotency_key, channel, provider, status, reason, escalate,
                                  checked_at.isoformat(), ref)
        return replace(v, signature=self._sign(v))

    def _sign(self, v: ReconciliationVerdict) -> str:
        return hmac.new(self._key, v.body(), hashlib.sha256).hexdigest()

    def verify(self, v: ReconciliationVerdict) -> bool:
        return bool(v.signature) and hmac.compare_digest(v.signature, self._sign(v))


def provider_check_port(verdicts: Iterable[ReconciliationVerdict],
                        signer: VerdictSigner) -> Callable[[str, str], str]:
    """A (job_id, idempotency_key) -> SENT / NOT_SENT / UNKNOWN port for the control plane.

    Unsigned or tampered verdicts are ignored. Once any verdict says SENT, the answer stays SENT
    (a sent message is never aborted). SENT and NOT_SENT together also answer SENT.
    """
    seen: dict[tuple[str, str], set[str]] = {}
    for v in verdicts:
        if signer.verify(v):
            seen.setdefault((v.job_id, v.idempotency_key), set()).add(v.provider_check)

    def port(job_id: str, key: str) -> str:
        checks = seen.get((job_id, key), set())
        if "SENT" in checks:
            return "SENT"
        return "NOT_SENT" if checks == {"NOT_SENT"} else "UNKNOWN"

    return port
