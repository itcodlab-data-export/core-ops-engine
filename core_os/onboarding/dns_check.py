"""CORE-022: DNS deliverability + domain isolation check for an owned sending domain.

DNS answers come from an injected DnsProbe (no network code here). Fail closed: a probe error,
a missing record or any doubt is a list of problems, and the pipeline rejects on any problem.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Mapping, Protocol, runtime_checkable

DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
DMARC_POLICIES = {"none", "quarantine", "reject"}


@dataclass(frozen=True)
class DnsRecords:
    txt: tuple[str, ...] = ()
    mx: tuple[str, ...] = ()
    dkim: Mapping[str, str] = field(default_factory=dict)  # selector -> TXT value
    dmarc: str | None = None


@runtime_checkable
class DnsProbe(Protocol):
    def lookup(self, domain: str) -> DnsRecords: ...


def _is_same_or_parent(domain: str, other: str) -> bool:
    return domain == other or other.endswith("." + domain)


def check_isolation(sending: str, primary: str) -> list[str]:
    """The sending domain must be dedicated: not the primary domain and not a parent of it."""
    if not DOMAIN.match(sending) or not DOMAIN.match(primary):
        return ["domain name is not valid"]
    if _is_same_or_parent(sending, primary):
        return ["sending domain is not isolated from the primary domain"]
    return []


def check_records(rec: DnsRecords, verification_token: str, spf_include: str | None = None) -> list[str]:
    problems = []
    if not verification_token or f"core-ops-verify={verification_token}" not in rec.txt:
        problems.append("domain ownership not verified (TXT core-ops-verify missing)")
    spf = [t for t in rec.txt if t.lower().startswith("v=spf1")]
    if len(spf) != 1:
        problems.append("exactly one SPF record is required")
    else:
        terms = spf[0].lower().split()
        if terms[-1] not in ("-all", "~all"):
            problems.append("SPF must end with -all or ~all")
        if spf_include and f"include:{spf_include.lower()}" not in terms:
            problems.append("SPF does not include the workspace provider")
    if not rec.mx:
        problems.append("no MX record")
    if not any(v.lower().replace(" ", "").startswith("v=dkim1;") and "p=" in v for v in rec.dkim.values()):
        problems.append("no DKIM key published")
    dmarc = (rec.dmarc or "").lower().replace(" ", "")
    tags = dict(t.split("=", 1) for t in dmarc.split(";") if "=" in t)
    if tags.get("v") != "dmarc1" or tags.get("p") not in DMARC_POLICIES:
        problems.append("no valid DMARC policy")
    return problems


class DomainRegistry:
    """One sending domain belongs to one workspace. A second claim is refused (isolation)."""

    def __init__(self) -> None:
        self._owners: dict[str, str] = {}
        self._lock = threading.Lock()

    def claim(self, domain: str, workspace_id: str) -> bool:
        with self._lock:
            owner = self._owners.setdefault(domain, workspace_id)
        return owner == workspace_id

    def release(self, domain: str, workspace_id: str) -> None:
        with self._lock:
            if self._owners.get(domain) == workspace_id:
                del self._owners[domain]

    def owner(self, domain: str) -> str | None:
        return self._owners.get(domain)
