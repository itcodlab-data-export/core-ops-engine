"""PII-free record builders for the ML data warehouse (PR #34).

`entity_hash` = HMAC-SHA256(ML_HASH_SALT, kind|value): a salted, one-way id. The salt comes only
from the environment and must be at least 32 characters; without it nothing can be built.
Records hold hashes, codes, buckets and numbers only. No address, name, phone or message text
is ever a field, and every field set is fixed per table (unknown keys are refused).
"""
from __future__ import annotations

import hashlib
import hmac
import os
from datetime import date, datetime
from typing import Any, Mapping

from ..errors import CoreOSError

SALT_ENV = "ML_HASH_SALT"
MIN_SALT_LEN = 32


class MlConfigError(CoreOSError):
    """The warehouse is not configured (missing or short salt)."""


class MlPiiLeakError(CoreOSError):
    """A record would leave the system with PII, a secret or raw text. Message names the
    table, field and rule only, never the value."""


TABLES: Mapping[str, frozenset[str]] = {
    "ml_outreach_outcomes": frozenset({"entity_hash", "angle_id", "pool", "industry_tag", "department_track",
                                       "signal_category", "outcome", "sent_week", "reply_delay_bucket"}),
    "ml_deliverability_snapshots": frozenset({"sender_hash", "day", "country", "inbox_rate", "spam_rate",
                                              "bounce_rate", "placement_checks"}),
    "ml_human_feedback": frozenset({"entity_hash", "reviewer_hash", "label", "reason_code", "week"}),
}
OUTCOMES = frozenset({"POSITIVE", "QUESTION", "NEGATIVE", "OPT_OUT", "NEUTRAL", "BOUNCE", "NO_REPLY"})
FEEDBACK_LABELS = frozenset({"CORRECT", "WRONG_INTENT", "WRONG_BOT", "WRONG_COUNTRY", "OTHER"})
DELAY_BUCKETS = ((3600, "lt_1h"), (86400, "lt_1d"), (7 * 86400, "lt_7d"))


class Anonymizer:
    def __init__(self, salt: str) -> None:
        if not isinstance(salt, str) or len(salt) < MIN_SALT_LEN:
            raise MlConfigError(f"{SALT_ENV} must be set (at least {MIN_SALT_LEN} characters)")
        self._salt = salt.encode()

    def __repr__(self) -> str:
        return "Anonymizer(salt=[REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Anonymizer":
        env = os.environ if env is None else env
        return cls(env.get(SALT_ENV, ""))

    def entity_hash(self, kind: str, value: str) -> str:
        if not kind or not isinstance(value, str) or not value.strip():
            raise ValueError("entity_hash needs a kind and a non-empty value")
        msg = f"{kind}|{value.strip().lower()}".encode()
        return hmac.new(self._salt, msg, hashlib.sha256).hexdigest()


def _week(d: date | datetime) -> str:
    y, w, _ = d.isocalendar()
    return f"{y}-W{w:02d}"


def delay_bucket(seconds: float | None) -> str:
    if seconds is None:
        return "none"
    return next((name for limit, name in DELAY_BUCKETS if seconds < limit), "gte_7d")


def _code(v: Any, allowed: frozenset[str] | None = None) -> str:
    if not isinstance(v, str) or not v or len(v) > 64 or (allowed is not None and v not in allowed):
        raise ValueError("invalid code value")
    return v


def outreach_outcome(an: Anonymizer, *, contact: str, angle_id: str, pool: str, industry_tag: str,
                     department_track: str, signal_category: str, outcome: str, sent_at: datetime,
                     reply_delay_s: float | None) -> dict:
    return {"entity_hash": an.entity_hash("contact", contact), "angle_id": _code(angle_id), "pool": _code(pool),
            "industry_tag": _code(industry_tag), "department_track": _code(department_track),
            "signal_category": _code(signal_category), "outcome": _code(outcome, OUTCOMES),
            "sent_week": _week(sent_at), "reply_delay_bucket": delay_bucket(reply_delay_s)}


def _rate(v: Any) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 100:
        raise ValueError("rates are percentages 0..100")
    return round(float(v), 3)


def deliverability_snapshot(an: Anonymizer, *, sender: str, day: date, country: str, inbox_rate: float,
                            spam_rate: float, bounce_rate: float, placement_checks: int) -> dict:
    if isinstance(placement_checks, bool) or not isinstance(placement_checks, int) or placement_checks < 0:
        raise ValueError("placement_checks must be a non-negative int")
    return {"sender_hash": an.entity_hash("sender", sender), "day": day.isoformat(), "country": _code(country),
            "inbox_rate": _rate(inbox_rate), "spam_rate": _rate(spam_rate), "bounce_rate": _rate(bounce_rate),
            "placement_checks": placement_checks}


def human_feedback(an: Anonymizer, *, contact: str, reviewer: str, label: str, reason_code: str,
                   at: datetime) -> dict:
    return {"entity_hash": an.entity_hash("contact", contact), "reviewer_hash": an.entity_hash("reviewer", reviewer),
            "label": _code(label, FEEDBACK_LABELS), "reason_code": _code(reason_code), "week": _week(at)}
