"""ISE*: RAW-only lead provenance intake from the lead platform.

- Accepts only records the source marks stage == "RAW". Anything that arrives claiming to be
  eligible, scored or already contacted is refused: eligibility is decided here, never upstream.
- Contacts become HMACs at once; the raw email and every field outside the provenance allow-list
  are dropped (zero PII past this point).
- Every normalised record is written as INELIGIBLE (the schema's "not yet eligible" value).
  Only the UPE compliance gate can later move a lead to ELIGIBLE.
Env: SIGNAL_BASE_URL, SIGNAL_TOKEN.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

from .. import compliance
from ..errors import ProviderContractChanged
from ..geo_compliance.pecr import is_freemail
from .base import AdapterError, EndpointConfig, Transport, contact_hmac, email_domain, hmac_hex

ENV_PREFIX = "SIGNAL"
INTAKE_STATUS = "INELIGIBLE"
PROVENANCE_KEYS = ("source_name", "source_url_ref", "collected_at", "lawful_basis", "notice_ref",
                   "consent_ref", "subscriber_type", "tps_checked", "on_tps")
UPSTREAM_ELIGIBILITY_KEYS = ("eligibility_status", "eligible", "score_verdict", "contacted")


class LeadRejected(AdapterError):
    """A record failed RAW-only intake. Nothing about it is written."""


@dataclass(frozen=True)
class IntakeRecord:
    """One row for raw_leads_intake. Holds no PII."""
    prospect_key: str
    contact_hmac: str
    jurisdiction: str
    source_name: str
    collected_at: str
    eligibility_status: str
    provenance: dict[str, Any]


def normalize(raw: Mapping[str, Any], hmac_key: bytes) -> IntakeRecord:
    if raw.get("stage") != "RAW":
        raise LeadRejected("only RAW records are accepted")
    for k in UPSTREAM_ELIGIBILITY_KEYS:
        if k in raw:
            raise LeadRejected(f"upstream eligibility field {k} is not accepted")
    email = raw.get("email")
    if not isinstance(email, str):
        raise LeadRejected("email missing")
    try:
        domain = email_domain(email)
    except AdapterError:
        raise LeadRejected("email malformed") from None
    source, collected = raw.get("source_name"), raw.get("collected_at")
    if not isinstance(source, str) or not source.strip():
        raise LeadRejected("source_name missing")
    try:
        datetime.fromisoformat(str(collected))
    except ValueError:
        raise LeadRejected("collected_at missing or not ISO-8601") from None
    c_hmac = contact_hmac(hmac_key, email)
    provenance = {k: raw[k] for k in PROVENANCE_KEYS if k in raw}
    provenance["email_domain_hmac"] = hmac_hex(hmac_key, domain)
    if is_freemail(domain):  # a free mailbox is a person (UK PECR), whatever the source claims
        provenance["subscriber_type"] = "individual"
    return IntakeRecord(
        prospect_key="pk_" + hmac_hex(hmac_key, f"prospect|{email.strip().lower()}")[:40],
        contact_hmac=c_hmac,
        jurisdiction=compliance.normalize(raw.get("jurisdiction")),
        source_name=source.strip(),
        collected_at=str(collected),
        eligibility_status=INTAKE_STATUS,
        provenance=provenance,
    )


@dataclass(frozen=True)
class IntakeReport:
    accepted: int
    rejected: dict[str, int]
    next_cursor: str | None


class SignalIntakeAdapter:
    """Pulls RAW records (read-only GET) and hands normalised rows to an injected sink."""

    def __init__(self, transport: Transport, config: EndpointConfig, hmac_key: bytes,
                 sink: Callable[[IntakeRecord], None]) -> None:
        if len(hmac_key) < 32:
            raise AdapterError("HMAC key must be at least 32 bytes")
        self._t, self._cfg, self._key, self._sink = transport, config, hmac_key, sink

    @classmethod
    def from_env(cls, transport: Transport, hmac_key: bytes, sink: Callable[[IntakeRecord], None],
                 env: Mapping[str, str] | None = None) -> "SignalIntakeAdapter":
        return cls(transport, EndpointConfig.from_env(ENV_PREFIX, env), hmac_key, sink)

    def __repr__(self) -> str:
        return f"SignalIntakeAdapter({self._cfg!r}, hmac_key=[REDACTED])"

    def ingest(self, records: Iterable[Mapping[str, Any]]) -> IntakeReport:
        accepted, rejected = 0, {}
        for raw in records:
            try:
                rec = normalize(raw, self._key)
            except LeadRejected as exc:
                rejected[str(exc)] = rejected.get(str(exc), 0) + 1
                continue
            self._sink(rec)
            accepted += 1
        return IntakeReport(accepted, rejected, None)

    def pull(self, cursor: str | None = None) -> IntakeReport:
        if cursor is not None and not re.fullmatch(r"[A-Za-z0-9._-]{1,200}", cursor):
            raise AdapterError("cursor has unexpected characters")
        path = "v1/leads?stage=RAW" + (f"&cursor={cursor}" if cursor else "")
        resp = self._t.request("GET", self._cfg.url(path), headers=self._cfg.headers())
        items = resp.body.get("items")
        if resp.status != 200 or not isinstance(items, list):
            raise ProviderContractChanged("lead platform contract mismatch")
        report = self.ingest(items)
        nxt = resp.body.get("next_cursor")
        return IntakeReport(report.accepted, report.rejected, nxt if isinstance(nxt, str) else None)
