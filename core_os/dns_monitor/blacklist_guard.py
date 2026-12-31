"""CD-05 / CD-06 reputation gate: blocklist listings and spam rate, with blast-radius containment.

A degraded domain (any blocklist listing, spam rate at or above 0.10%, or a reputation check that
could not run) has ONLY its own mailboxes quarantined. Other domains keep running.
A standby swap is never automatic: the guard emits a NEEDS_HUMAN_VERIFY review request naming
clean standby domains in the same region. The listing's cause must be fixed first; moving the
same mail to another domain to get around a blocklist is not something this code does.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Mapping, Protocol

from .dns_snapshot import MonitoredDomain

SPAM_RATE_CEILING_PCT = 0.10  # Postmaster spam rate must stay strictly below this
BLOCKLISTS = ("spamhaus_dbl", "spamhaus_zen", "surbl")


class ReputationPort(Protocol):
    def listings(self, domain: str) -> Mapping[str, bool]:
        """Blocklist name -> listed? Must answer for every list in BLOCKLISTS."""

    def spam_rate_pct(self, domain: str) -> float:
        """Postmaster-reported user spam rate in percent."""


@dataclass(frozen=True)
class ReputationDecision:
    domain: str
    status: str  # HEALTHY | QUARANTINED
    reasons: tuple[str, ...]
    quarantine: tuple[str, ...]  # mailbox / account ids paused (this domain only)
    review_request: dict | None


class BlacklistGuard:
    def __init__(self, port: ReputationPort, *, ceiling_pct: float = SPAM_RATE_CEILING_PCT) -> None:
        if not 0 < ceiling_pct <= SPAM_RATE_CEILING_PCT:
            raise ValueError("spam-rate ceiling may only be tightened")
        self._port, self._ceiling = port, ceiling_pct

    def _reasons(self, domain: str) -> list[str]:
        try:
            listed = dict(self._port.listings(domain))
            rate = float(self._port.spam_rate_pct(domain))
        except Exception as exc:  # fail closed
            return [f"REPUTATION_CHECK_FAILED:{type(exc).__name__}"]
        reasons = [f"MISSING_ANSWER:{b}" for b in BLOCKLISTS if not isinstance(listed.get(b), bool)]
        reasons += [f"LISTED:{b}" for b, hit in sorted(listed.items()) if hit is True]
        if not rate >= 0 or rate >= self._ceiling:  # also catches NaN
            reasons.append(f"SPAM_RATE_AT_OR_ABOVE_{self._ceiling:.2f}PCT")
        return reasons

    def evaluate(self, domain: MonitoredDomain, standby: list[MonitoredDomain], now: datetime) -> ReputationDecision:
        reasons = self._reasons(domain.domain)
        if not reasons:
            return ReputationDecision(domain.domain, "HEALTHY", (), (), None)
        candidates = [s.domain for s in standby if s.region == domain.region and s.domain != domain.domain
                      and not self._reasons(s.domain)]
        review = {"trigger": "NEEDS_HUMAN_VERIFY", "type": "STANDBY_SWAP_REVIEW", "domain": domain.domain,
                  "region": domain.region, "reasons": reasons, "standby_candidates": candidates,
                  "auto_swap": False, "precondition": "find and fix the cause of the listing or complaints first",
                  "issued_at": now.isoformat()}
        return ReputationDecision(domain.domain, "QUARANTINED", tuple(reasons), tuple(domain.mailboxes), review)
