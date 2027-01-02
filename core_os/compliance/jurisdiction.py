"""Dynamic Compliance Engine (fail closed).

Only US, IN and UK are supported. Everything else (CA, DE, AE, unknown) is DENY.
Missing data is never assumed compliant.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Any, Mapping

# DPDP Rules 2025: main obligations apply from 13 May 2027 (18-month phase-in).
DPDP_FULL_ENFORCEMENT = date(2027, 5, 13)
SUPPORTED = {"US", "IN", "UK"}
ALIASES = {"GB": "UK", "USA": "US", "IND": "IN"}
LAWFUL_BASES = {"consent", "legitimate_use"}


@dataclass(frozen=True)
class ComplianceResult:
    allowed: bool
    rule: str
    jurisdiction: str


def normalize(jurisdiction: str | None) -> str:
    code = (jurisdiction or "").strip().upper()
    return ALIASES.get(code, code) or "UNKNOWN"


def _deny(rule: str, j: str) -> ComplianceResult:
    return ComplianceResult(False, rule, j)


def _flag(m: Mapping[str, Any], key: str) -> bool:
    return m.get(key) is True


def _text(m: Mapping[str, Any], key: str) -> bool:
    value = m.get(key)
    return isinstance(value, str) and bool(value.strip())


def check(jurisdiction: str | None, channel: str, action: str, message: Mapping[str, Any],
          provenance: Mapping[str, Any] | None, *, today: date) -> ComplianceResult:
    j = normalize(jurisdiction)
    if j not in SUPPORTED:
        return _deny(f"JURISDICTION_BLOCKED:{j}", j)
    if provenance is None:
        return _deny("PROVENANCE_MISSING", j)
    if provenance.get("eligibility_status") != "ELIGIBLE":
        return _deny("LEAD_NOT_ELIGIBLE", j)
    if not (_text(provenance, "source_name") and provenance.get("collected_at")
            and (_text(provenance, "source_url") or _text(provenance, "source_url_ref"))):
        return _deny("PROVENANCE_INCOMPLETE", j)
    if not _flag(message, "sender_identified") or not _flag(message, "has_opt_out"):
        return _deny("SENDER_OR_OPT_OUT_MISSING", j)

    if j == "US":
        if channel == "mail":
            if not _flag(message, "physical_address_present"):
                return _deny("CAN_SPAM_NO_POSTAL_ADDRESS", j)
            if not _flag(message, "subject_not_deceptive"):
                return _deny("CAN_SPAM_DECEPTIVE_SUBJECT", j)
        return ComplianceResult(True, "CAN_SPAM_OK", j)

    if j == "IN":
        if today >= DPDP_FULL_ENFORCEMENT:
            basis = provenance.get("lawful_basis")
            if basis not in LAWFUL_BASES:
                return _deny("DPDP_NO_LAWFUL_BASIS", j)
            if not provenance.get("notice_ref"):
                return _deny("DPDP_NO_NOTICE", j)
            if basis == "consent" and not provenance.get("consent_ref"):
                return _deny("DPDP_NO_CONSENT_RECORD", j)
        return ComplianceResult(True, "DPDP_PROVENANCE_OK", j)

    # UK PECR: unsolicited electronic marketing to corporate subscribers only.
    if provenance.get("subscriber_type") != "corporate":
        return _deny("PECR_NOT_CORPORATE", j)
    if action == "call":
        if not _flag(provenance, "tps_checked") or provenance.get("on_tps") is not False:
            return _deny("PECR_TPS_CTPS", j)
    return ComplianceResult(True, "PECR_CORPORATE_OK", j)
