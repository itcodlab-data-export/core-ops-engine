"""CD-09: compare the current DNS snapshot with the baseline and pause on critical drift.

Critical (emits a DNS_DRIFT_CRITICAL pause for the domain's mailboxes only):
- a mail-critical record behind the Cloudflare proxy (MX host A / CNAME, watched mail hosts,
  or an SPF ip4 / ip6 range inside Cloudflare's proxy space),
- SPF missing or at 10+ DNS lookups (PermError), DKIM selector missing or under 2048 bits,
- DMARC missing or weaker than quarantine, MX missing or changed, tracking CNAME changed,
- a baseline older than 7 days (the weekly check is overdue), or a snapshot that could not be taken.
Any other difference from the baseline is a WARNING and pauses nothing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable

from .cloudflare import cname_is_proxied, ip_is_proxied
from .dns_snapshot import SPF_LIMIT, DnsResolver, DnsSnapshot, MonitoredDomain, take_snapshot

MIN_DKIM_BITS = 2048
MAX_BASELINE_AGE = timedelta(days=7)
DMARC_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # CRITICAL | WARNING
    detail: str


@dataclass(frozen=True)
class DriftReport:
    domain: str
    findings: tuple[Finding, ...]
    directive: dict | None = field(default=None)

    @property
    def critical(self) -> bool:
        return any(f.severity == "CRITICAL" for f in self.findings)


def _proxy_findings(cur: DnsSnapshot) -> list[Finding]:
    out = []
    for host, ips in sorted(cur.host_ips.items()):
        if any(ip_is_proxied(ip) for ip in ips):
            out.append(Finding("CLOUDFLARE_PROXIED_MAIL_A", "CRITICAL", host))
    for host, names in sorted(cur.host_cnames.items()):
        if any(cname_is_proxied(n) for n in names):
            out.append(Finding("CLOUDFLARE_PROXIED_MAIL_CNAME", "CRITICAL", host))
    if any(ip_is_proxied(n) for n in cur.spf_networks):
        out.append(Finding("CLOUDFLARE_RANGE_IN_SPF", "CRITICAL", "SPF authorises a Cloudflare proxy range"))
    return out


def _health_findings(base: DnsSnapshot, cur: DnsSnapshot) -> list[Finding]:
    out = []
    if cur.spf is None or cur.spf_lookups is None:
        out.append(Finding("SPF_PERMERROR", "CRITICAL", "SPF missing, duplicated or unresolvable"))
    elif cur.spf_lookups >= SPF_LIMIT:
        out.append(Finding("SPF_LOOKUP_LIMIT", "CRITICAL", f"{cur.spf_lookups} DNS lookups (limit < {SPF_LIMIT})"))
    for sel, bits in sorted(cur.dkim_bits.items()):
        if bits < MIN_DKIM_BITS:
            out.append(Finding("DKIM_WEAK_OR_MISSING", "CRITICAL", f"selector {sel}: {bits} bits"))
    strength = DMARC_STRENGTH.get(cur.dmarc_policy or "", -1)
    if strength < DMARC_STRENGTH["quarantine"]:
        out.append(Finding("DMARC_MISSING_OR_WEAK", "CRITICAL", f"p={cur.dmarc_policy or 'missing'}"))
    elif strength < DMARC_STRENGTH.get(base.dmarc_policy or "", -1):
        out.append(Finding("DMARC_WEAKENED", "CRITICAL", f"{base.dmarc_policy} -> {cur.dmarc_policy}"))
    if not cur.mx or cur.mx != base.mx:
        out.append(Finding("MX_CHANGED", "CRITICAL", "MX missing or different from baseline"))
    if cur.tracking_cname != base.tracking_cname:
        out.append(Finding("TRACKING_CNAME_CHANGED", "CRITICAL", "tracking CNAME differs from baseline"))
    return out


def _warnings(base: DnsSnapshot, cur: DnsSnapshot, already: set[str]) -> list[Finding]:
    out = []
    for name in ("spf", "spf_networks", "host_ips", "host_cnames", "dkim_bits"):
        if getattr(base, name) != getattr(cur, name) and name not in already:
            out.append(Finding("DNS_CHANGED", "WARNING", name))
    return out


def detect_drift(resolver: DnsResolver, domain: MonitoredDomain, baseline: DnsSnapshot | None, now: datetime,
                 snapshot: Callable[..., DnsSnapshot] = take_snapshot) -> DriftReport:
    findings: list[Finding] = []
    try:
        cur = snapshot(resolver, domain, now)
    except Exception as exc:  # fail closed: an unreadable zone is treated as drifted
        findings.append(Finding("SNAPSHOT_FAILED", "CRITICAL", type(exc).__name__))
        cur = None
    if baseline is None:
        findings.append(Finding("NO_BASELINE", "CRITICAL", "record a baseline first"))
    elif now - baseline.taken_at > MAX_BASELINE_AGE:
        findings.append(Finding("BASELINE_STALE", "CRITICAL", "weekly re-check overdue"))
    if cur is not None:
        findings += _proxy_findings(cur)
        if baseline is not None:
            health = _health_findings(baseline, cur)
            findings += health + _warnings(baseline, cur, {"spf"} if health else set())
    report = DriftReport(domain.domain, tuple(findings))
    if not report.critical:
        return report
    directive = {"type": "DNS_DRIFT_CRITICAL", "action": "PAUSE", "domain": domain.domain,
                 "accounts": list(domain.mailboxes), "codes": sorted({f.code for f in findings
                                                                       if f.severity == "CRITICAL"}),
                 "issued_at": now.isoformat(), "resume": "operator re-baselines after the fix"}
    return DriftReport(domain.domain, report.findings, directive)
