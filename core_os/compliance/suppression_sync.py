"""Monotonic suppression_version deltas with a freemail domain guard.

A delta always moves the version by exactly +1 from the version it was built on; applying
one out of order is refused. Domain-wide suppression of a consumer mail domain (gmail.com,
yahoo.com, outlook.com, ...) is never allowed: the exact mailbox is suppressed instead.
Mailboxes leave this module only as hashes (from the injected hasher), never raw.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from ..errors import CoreOSError

FREEMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.co.uk", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
    "rediffmail.com", "zohomail.in", "zohomail.com",
})
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class SuppressionError(CoreOSError):
    """Bad suppression target or out-of-order version."""


class FreemailDomainError(SuppressionError):
    """Refused: domain-wide suppression of a consumer mail domain."""


def is_freemail(domain: str) -> bool:
    return domain.strip().lower().rstrip(".") in FREEMAIL_DOMAINS


@dataclass(frozen=True)
class SuppressionDelta:
    from_version: int
    to_version: int
    mailbox_hashes: tuple[str, ...]
    domains: tuple[str, ...]
    guard_hits: int  # domain-wide requests on freemail downgraded to the exact mailbox

    def sync_fields(self) -> dict[str, object]:
        """Fields for EAC /sync (apply_sync): add-only suppress list + new version."""
        return {"suppression_version": self.to_version, "suppress": list(self.mailbox_hashes)}


class SuppressionDeltaBuilder:
    def __init__(self, base_version: int, hasher: Callable[[str], str]) -> None:
        if not isinstance(base_version, int) or isinstance(base_version, bool) or base_version < 0:
            raise SuppressionError("base_version must be a non-negative int")
        self._base, self._hash = base_version, hasher
        self._mailboxes: set[str] = set()
        self._domains: set[str] = set()
        self._guard_hits = 0

    def suppress_mailbox(self, email: str, *, domain_wide: bool = False) -> None:
        addr = (email or "").strip().lower()
        local, sep, domain = addr.rpartition("@")
        if not sep or not local or not DOMAIN_RE.match(domain):
            raise SuppressionError("not an email address")
        h = self._hash(addr)
        if not isinstance(h, str) or not h or "@" in h:
            raise SuppressionError("hasher must return a non-empty hash, never the address")
        self._mailboxes.add(h)
        if domain_wide:
            if is_freemail(domain):
                self._guard_hits += 1
            else:
                self._domains.add(domain)

    def suppress_domain(self, domain: str) -> None:
        d = (domain or "").strip().lower().rstrip(".")
        if not DOMAIN_RE.match(d):
            raise SuppressionError("not a domain")
        if is_freemail(d):
            raise FreemailDomainError("consumer mail domain cannot be suppressed domain-wide")
        self._domains.add(d)

    def build(self) -> SuppressionDelta | None:
        """None when nothing changed (the version must not move without content)."""
        if not self._mailboxes and not self._domains:
            return None
        return SuppressionDelta(self._base, self._base + 1, tuple(sorted(self._mailboxes)),
                                tuple(sorted(self._domains)), self._guard_hits)


def apply_delta(current_version: int, delta: SuppressionDelta) -> int:
    """Return the new version, refusing gaps, replays and rollbacks."""
    if delta.from_version != current_version or delta.to_version != current_version + 1:
        raise SuppressionError("suppression delta out of order (version must move +1 from current)")
    return delta.to_version
