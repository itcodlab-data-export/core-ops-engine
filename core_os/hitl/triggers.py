"""The 7 mandatory human-review triggers. Anything that hits one of these stops and waits for a human."""
from __future__ import annotations

from enum import Enum


class HitlTrigger(str, Enum):
    MANUAL_AUTH_RECONSENT = "MANUAL_AUTH_RECONSENT"
    TWO_FACTOR_OWNER_VERIFY = "TWO_FACTOR_OWNER_VERIFY"
    COMPLIANCE_REVIEW_HOLD = "COMPLIANCE_REVIEW_HOLD"
    UNKNOWN_SEND_RECONCILIATION = "UNKNOWN_SEND_RECONCILIATION"
    CONSENT_CONFLICT = "CONSENT_CONFLICT"
    ACCOUNT_OWNERSHIP_MISMATCH = "ACCOUNT_OWNERSHIP_MISMATCH"
    REPEATED_SECURITY_FAILURES = "REPEATED_SECURITY_FAILURES"

    @property
    def description(self) -> str:
        return DESCRIPTIONS[self]


DESCRIPTIONS: dict[HitlTrigger, str] = {
    HitlTrigger.MANUAL_AUTH_RECONSENT: "OAuth / session needs the owner to re-consent",
    HitlTrigger.TWO_FACTOR_OWNER_VERIFY: "2FA or owner verification needs the owner",
    HitlTrigger.COMPLIANCE_REVIEW_HOLD: "jurisdiction or compliance rule put the action on hold",
    HitlTrigger.UNKNOWN_SEND_RECONCILIATION: "dispatch outcome is ambiguous and needs resolving",
    HitlTrigger.CONSENT_CONFLICT: "opt-in and opt-out records disagree",
    HitlTrigger.ACCOUNT_OWNERSHIP_MISMATCH: "tenant / account boundary does not match",
    HitlTrigger.REPEATED_SECURITY_FAILURES: "security failures crossed the alert threshold",
}

ALL_TRIGGERS: tuple[HitlTrigger, ...] = tuple(HitlTrigger)
if len(ALL_TRIGGERS) != 7 or set(DESCRIPTIONS) != set(ALL_TRIGGERS):  # pragma: no cover - import-time guard
    raise RuntimeError("HITL trigger table must hold exactly the 7 mandatory triggers")
