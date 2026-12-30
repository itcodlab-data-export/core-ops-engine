"""Numbered fail-closed registry. Any exception inside a check (resolver error, bad data) = FAIL."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import checks_auth as a
from . import checks_drift as d
from . import checks_infra as i
from .profile import DomainProfile, Resolver

Check = Callable[[DomainProfile, Resolver], "tuple[bool, str]"]

REGISTRY: dict[str, tuple[str, Check]] = {
    "CD-01": ("SPF single record, < 10 DNS lookups, strict all", a.cd01_spf),
    "CD-02": ("DKIM selector present with a 2048-bit RSA key", a.cd02_dkim),
    "CD-03": ("DMARC p=quarantine or p=reject before ACTIVE", a.cd03_dmarc),
    "CD-04": ("cold vs bulk / transactional subdomain split", i.cd04_stream_split),
    "CD-05": ("custom tracking domain CNAME", i.cd05_tracking_cname),
    "CD-06": ("forward-confirmed reverse DNS for sending IPs", i.cd06_reverse_dns),
    "CD-07": ("MTA-STS and TLS-RPT published", i.cd07_mta_sts),
    "CD-08": ("MX present and resolving", i.cd08_mx),
    "CD-09": ("weekly DNS drift + no Cloudflare proxy on mail records", d.cd09_drift_and_proxy),
    "CD-10": ("cold domain isolated from the primary domain", d.cd10_cold_isolation),
}


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    title: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class Report:
    domain: str
    results: tuple[CheckResult, ...]

    @property
    def failed(self) -> list[str]:
        return [x.check_id for x in self.results if not x.passed]


def run_one(check_id: str, profile: DomainProfile, resolver: Resolver) -> CheckResult:
    title, fn = REGISTRY[check_id]
    try:
        passed, detail = fn(profile, resolver)
    except Exception as exc:  # fail closed: a check that cannot run never passes
        passed, detail = False, f"check could not run: {type(exc).__name__}"
    return CheckResult(check_id, title, passed is True, detail)


def run_all(profile: DomainProfile, resolver: Resolver) -> Report:
    return Report(profile.cold_domain, tuple(run_one(c, profile, resolver) for c in REGISTRY))


def graduation_allowed(report: Report) -> bool:
    """PENDING -> ACTIVE only when all ten checks ran and passed."""
    return len(report.results) == len(REGISTRY) and not report.failed
