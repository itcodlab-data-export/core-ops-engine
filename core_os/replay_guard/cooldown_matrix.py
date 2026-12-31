"""Unified cross-channel cooldowns, region-scoped (US / IN / UK), evaluated all-or-nothing.

Rules for a planned touch of prospect P at company C on channel K:
- cross-channel: P was touched on another channel within the region's cross-channel window (5-7 d),
- same-company: another prospect at C was touched within the region's P1 -> P2 window (7-10 d),
- exhausted: P's sequence ended (exhausted) within 90 d,
- same-channel repeats are left to the sequence scheduler.
Fail closed: a touch with no timestamp, an unknown region or a naive time raises CooldownActiveError.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable


class CooldownActiveError(Exception):
    def __init__(self, reasons: list[str], until: datetime | None) -> None:
        super().__init__("cooldown active: " + ", ".join(reasons))
        self.reasons = reasons
        self.until = until


@dataclass(frozen=True)
class RegionRule:
    cross_channel: timedelta
    same_company: timedelta
    exhausted: timedelta


REGION_RULES = {
    "US": RegionRule(timedelta(days=5), timedelta(days=7), timedelta(days=90)),
    "IN": RegionRule(timedelta(days=7), timedelta(days=10), timedelta(days=90)),
    "UK": RegionRule(timedelta(days=7), timedelta(days=10), timedelta(days=90)),
}


@dataclass(frozen=True)
class Touch:
    tenant_id: str
    prospect_key: str
    company_key: str
    channel: str
    region: str
    at: datetime | None
    exhausted: bool = False  # True = this touch ended the prospect's sequence


class CooldownMatrix:
    def __init__(self, rules: dict[str, RegionRule] | None = None) -> None:
        self._rules = dict(REGION_RULES if rules is None else rules)
        for region, base in REGION_RULES.items():
            mine = self._rules.get(region)
            if mine is None or mine.cross_channel < base.cross_channel or mine.same_company < base.same_company \
                    or mine.exhausted < base.exhausted:
                raise ValueError(f"cooldowns for {region} may only be lengthened")

    def check(self, planned: Touch, history: Iterable[Touch], now: datetime) -> datetime:
        """Return the moment the planned touch is allowed (now), or raise CooldownActiveError."""
        if now.tzinfo is None:
            raise CooldownActiveError(["NOW_WITHOUT_TIMEZONE"], None)
        rule = self._rules.get(planned.region)
        if rule is None:
            raise CooldownActiveError([f"REGION_NOT_SUPPORTED:{planned.region}"], None)
        reasons: list[str] = []
        until: datetime | None = None
        for t in history:
            if t.tenant_id != planned.tenant_id:
                continue  # tenants never see each other's history
            if t.at is None or t.at.tzinfo is None:
                raise CooldownActiveError(["TOUCH_TIMESTAMP_MISSING"], None)
            hits = []
            if t.prospect_key == planned.prospect_key:
                if t.channel != planned.channel:
                    hits.append(("CROSS_CHANNEL", t.at + rule.cross_channel))
                if t.exhausted:
                    hits.append(("SEQUENCE_EXHAUSTED", t.at + rule.exhausted))
            elif t.company_key == planned.company_key:
                hits.append(("SAME_COMPANY_P1_P2", t.at + rule.same_company))
            for code, end in hits:
                if end > now:
                    reasons.append(code)
                    until = end if until is None or end > until else until
        if reasons:
            raise CooldownActiveError(sorted(set(reasons)), until)
        return now

    def lock_row(self, planned: Touch, history: Iterable[Touch], now: datetime, job_id: str, branch: str) -> dict:
        """prospect_locks-shaped row for the planned touch, after check() passes (lock = cross-channel window)."""
        self.check(planned, history, now)
        return {"prospect_key": planned.prospect_key, "locked_by_branch": branch,
                "locked_by_job_id": job_id, "expires_at": now + self._rules[planned.region].cross_channel}
