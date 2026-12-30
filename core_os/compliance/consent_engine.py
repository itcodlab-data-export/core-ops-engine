"""Fail-closed consent and legal-basis evaluator (India DPDP Act + US CAN-SPAM).

Engineering defaults, not legal advice. Anything missing, unknown or contradictory = BLOCK.
DPDP milestones (DPDP Rules 2025): consent-manager provisions from 13 Nov 2026,
full obligations (notice, purpose limits, withdrawal) from 13 May 2027.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from enum import Enum
from typing import Any, Mapping

DPDP_CONSENT_MANAGER_FROM = date(2026, 11, 13)
DPDP_FULL_FROM = date(2027, 5, 13)
INQUIRY_WINDOW_DAYS = 90
JURISDICTIONS = {"IN", "US"}
CHANNELS = {"mail", "api", "social"}


class Basis(str, Enum):
    EXPLICIT_OPT_IN = "EXPLICIT_OPT_IN"
    LEGITIMATE_BUSINESS_INQUIRY = "LEGITIMATE_BUSINESS_INQUIRY"
    WITHDRAWN = "WITHDRAWN"
    SUPPRESSED = "SUPPRESSED"


@dataclass(frozen=True)
class ConsentDecision:
    allowed: bool
    reason: str
    basis: str | None = None

    @property
    def verdict(self) -> str:
        return "ALLOW" if self.allowed else "BLOCK"


def _block(reason: str, basis: str | None = None) -> ConsentDecision:
    return ConsentDecision(False, reason, basis)


def _date(v: Any) -> date | None:
    if isinstance(v, datetime):
        return v.date()
    return v if isinstance(v, date) else None


def _ref(rec: Mapping[str, Any], key: str) -> bool:
    v = rec.get(key)
    return isinstance(v, str) and bool(v.strip())


def _opt_in(rec: Mapping[str, Any], j: str, today: date) -> ConsentDecision:
    b = Basis.EXPLICIT_OPT_IN.value
    captured = _date(rec.get("captured_at"))
    if not _ref(rec, "consent_ref") or captured is None or captured > today:
        return _block("OPT_IN_RECORD_INCOMPLETE", b)
    if j == "IN":
        if today >= DPDP_FULL_FROM and not _ref(rec, "notice_ref"):
            return _block("DPDP_NOTICE_MISSING", b)
        if today >= DPDP_CONSENT_MANAGER_FROM and rec.get("via_consent_manager") is True \
                and not _ref(rec, "consent_manager_id"):
            return _block("DPDP_CONSENT_MANAGER_ID_MISSING", b)
    return ConsentDecision(True, "OPT_IN_OK", b)


def _inquiry(rec: Mapping[str, Any], j: str, channel: str, today: date) -> ConsentDecision:
    b = Basis.LEGITIMATE_BUSINESS_INQUIRY.value
    at = _date(rec.get("inquiry_at"))
    if not _ref(rec, "inquiry_ref") or at is None or at > today:
        return _block("INQUIRY_RECORD_INCOMPLETE", b)
    if (today - at).days > INQUIRY_WINDOW_DAYS:
        return _block("INQUIRY_EXPIRED", b)
    if rec.get("purpose") != "inquiry_response":
        return _block("PURPOSE_NOT_INQUIRY_RESPONSE", b)
    if j == "US" and channel == "mail" and rec.get("opt_out_honored") is not True:
        return _block("CAN_SPAM_OPT_OUT_NOT_HONORED", b)
    if j == "IN" and today >= DPDP_FULL_FROM and not _ref(rec, "notice_ref"):
        return _block("DPDP_NOTICE_MISSING", b)
    return ConsentDecision(True, "INQUIRY_OK", b)


def evaluate(record: Mapping[str, Any] | None, *, jurisdiction: str, channel: str,
             today: date) -> ConsentDecision:
    """Return ALLOW only for a complete, unambiguous, current consent record."""
    j = (jurisdiction or "").strip().upper()
    if j not in JURISDICTIONS:
        return _block("JURISDICTION_UNSUPPORTED")
    if channel not in CHANNELS:
        return _block("CHANNEL_UNSUPPORTED")
    if not isinstance(record, Mapping):
        return _block("CONSENT_RECORD_MISSING")
    raw = record.get("basis")
    try:
        basis = Basis(raw)
    except ValueError:
        return _block("CONSENT_BASIS_AMBIGUOUS")
    if basis in (Basis.WITHDRAWN, Basis.SUPPRESSED):
        return _block(f"CONSENT_{basis.value}", basis.value)
    if record.get("withdrawn_at") is not None or record.get("suppressed") is True:
        return _block("CONSENT_CONTRADICTORY", basis.value)
    if basis is Basis.EXPLICIT_OPT_IN:
        return _opt_in(record, j, today)
    return _inquiry(record, j, channel, today)
