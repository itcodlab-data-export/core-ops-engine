"""M*: contract client for the external mail engine.

UPE calls MailEngineAdapter as its Provider (the only outbound path). The adapter
- refuses unless all nine engine safety flags L1..L9 are present and True (fail closed),
- sends only HMACs and ids (zero PII), keyed by the UPE idempotency key,
- maps the engine's X15 IMAP Sent reconciliation answer to an inbound provider sent check event.
Env: MAIL_ENGINE_BASE_URL, MAIL_ENGINE_TOKEN.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Mapping

from ..errors import ProviderChallenge, ProviderContractChanged
from ..mbc import Job
from .base import AdapterError, EndpointConfig, Transport

ENV_PREFIX = "MAIL_ENGINE"
SAFETY_FLAGS = tuple(f"L{n}" for n in range(1, 10))
# X15: engine's IMAP Sent folder check -> inbound event type (None = still unknown, keep reconciling)
X15_STATUS_MAP: dict[str, str | None] = {
    "FOUND_IN_SENT": "provider_sent",
    "NOT_IN_SENT_FINAL": "provider_not_sent",
    "NOT_IN_SENT_YET": None,
    "IMAP_UNAVAILABLE": None,
    "PENDING": None,
}
CHALLENGE_STATUSES = {429, 451}


class SafetyFlagsFailed(AdapterError):
    def __init__(self, failed: list[str]) -> None:
        super().__init__(f"mail engine safety flags not satisfied: {','.join(failed)}")
        self.failed = failed


def failed_safety_flags(flags: Mapping[str, Any] | None) -> list[str]:
    """Every L1..L9 flag must be exactly True. Missing, False or non-bool = failed."""
    flags = flags or {}
    return [f for f in SAFETY_FLAGS if flags.get(f) is not True]


class MailEngineAdapter:
    """Provider for UPE.dispatch. Never call it directly: UPE runs every gate first."""

    def __init__(self, transport: Transport, config: EndpointConfig) -> None:
        self._t = transport
        self._cfg = config

    @classmethod
    def from_env(cls, transport: Transport, env: Mapping[str, str] | None = None) -> "MailEngineAdapter":
        return cls(transport, EndpointConfig.from_env(ENV_PREFIX, env))

    def __repr__(self) -> str:
        return f"MailEngineAdapter({self._cfg!r})"

    def preflight(self, job: Job) -> list[str]:
        """Callers check this before authorize; send() re-checks it (defence in depth)."""
        if job.channel != "mail":
            return ["CHANNEL_NOT_MAIL"]
        return failed_safety_flags(job.payload.get("safety_flags"))

    def request_body(self, job: Job, idempotency_key: str) -> dict[str, Any]:
        return {
            "idempotency_key": idempotency_key,
            "job_id": job.job_id,
            "branch": job.branch,
            "account_id": job.account_id,
            "prospect_key": job.prospect_key,
            "contact_hmac": job.contact_hmac,
            "template_ref": job.payload.get("template_ref"),
            "safety_flags": {f: True for f in SAFETY_FLAGS},
        }

    def send(self, job: Job, idempotency_key: str) -> str:
        failed = self.preflight(job)
        if failed:
            raise SafetyFlagsFailed(failed)  # raised before any transport call: nothing left the box
        resp = self._t.request("POST", self._cfg.url("v1/messages"), headers=self._cfg.headers(),
                               json_body=self.request_body(job, idempotency_key))
        if resp.status in CHALLENGE_STATUSES or resp.body.get("status") == "CHALLENGE":
            raise ProviderChallenge(f"mail engine answered {resp.status}")
        msg_id = resp.body.get("message_id")
        if resp.status not in (200, 201, 202) or not isinstance(msg_id, str) or not msg_id:
            raise ProviderContractChanged(f"mail engine contract mismatch (status {resp.status})")
        if resp.body.get("idempotency_key") not in (None, idempotency_key):
            raise ProviderContractChanged("mail engine echoed another idempotency key")
        return msg_id

    def reconcile(self, job_id: str, idempotency_key: str, *, now: datetime | None = None) -> dict[str, Any] | None:
        """X15: ask the engine whether the message is in the IMAP Sent folder.

        Returns an unsigned inbound event (source provider_sent_check) or None while unknown.
        Sign it with core_os.inbound.sign and feed it to InboundProcessor.process.
        """
        resp = self._t.request("GET", self._cfg.url(f"v1/messages/{idempotency_key}/sent-check"),
                               headers=self._cfg.headers())
        status = resp.body.get("x15_status")
        if resp.status != 200 or status not in X15_STATUS_MAP:
            raise ProviderContractChanged("mail engine X15 answer not recognised")
        etype = X15_STATUS_MAP[status]
        if etype is None:
            return None
        ts = (now or datetime.now(timezone.utc)).isoformat()
        payload: dict[str, Any] = {"job_id": job_id}
        if etype == "provider_sent" and isinstance(resp.body.get("message_id"), str):
            payload["provider_msg_id"] = resp.body["message_id"]
        event_id = "x15:" + hashlib.sha256(f"{idempotency_key}|{etype}".encode()).hexdigest()[:32]
        return {"event_id": event_id, "source": "provider_sent_check", "event_ts": ts, "type": etype,
                "payload": payload}
