"""Multi-domain DNS drift matrix from recorded answers (no network).

Each domain is judged on its own; only domains with a critical finding get a PAUSE, so one bad
zone never stops the others (blast-radius containment).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

SPF_LIMIT = 10
DMARC_RANK = {"none": 0, "quarantine": 1, "reject": 2}
CF_RANGES = tuple(ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32"))


def proxied(value: str) -> bool:
    v = value.strip().lower().rstrip(".")
    if v.endswith(".cdn.cloudflare.net"):
        return True
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return False
    return any(net.version == r.version and (net.subnet_of(r) or r.subnet_of(net)) for r in CF_RANGES)


@dataclass(frozen=True)
class DomainRecords:
    domain: str
    spf_lookups: int | None  # None = SPF missing or PermError
    dmarc_policy: str | None
    mail_targets: tuple[str, ...] = ()  # A / AAAA / CNAME answers of MX and mail hosts
    spf_networks: tuple[str, ...] = ()


@dataclass(frozen=True)
class MatrixRow:
    domain: str
    codes: tuple[str, ...]
    action: str  # OK | PAUSE


@dataclass(frozen=True)
class DriftMatrix:
    rows: tuple[MatrixRow, ...]
    summary: dict[str, int] = field(default_factory=dict)

    def paused(self) -> list[str]:
        return [r.domain for r in self.rows if r.action == "PAUSE"]


def judge(base: DomainRecords | None, cur: DomainRecords | None) -> tuple[str, ...]:
    if cur is None:
        return ("RECORDS_UNAVAILABLE",)
    codes = []
    if base is None:
        codes.append("NO_BASELINE")
    if cur.spf_lookups is None:
        codes.append("SPF_PERMERROR")
    elif cur.spf_lookups >= SPF_LIMIT:
        codes.append("SPF_LOOKUP_LIMIT")
    rank = DMARC_RANK.get((cur.dmarc_policy or "").lower(), -1)
    if rank < DMARC_RANK["quarantine"]:
        codes.append("DMARC_MISSING_OR_WEAK")
    elif base is not None and rank < DMARC_RANK.get((base.dmarc_policy or "").lower(), -1):
        codes.append("DMARC_REGRESSED")
    if any(proxied(t) for t in cur.mail_targets):
        codes.append("CLOUDFLARE_PROXIED_MAIL_RECORD")
    if any(proxied(n) for n in cur.spf_networks):
        codes.append("CLOUDFLARE_RANGE_IN_SPF")
    return tuple(codes)


def evaluate_matrix(baseline: dict[str, DomainRecords], current: dict[str, DomainRecords | None]) -> DriftMatrix:
    rows = []
    for domain in sorted(set(baseline) | set(current)):
        codes = judge(baseline.get(domain), current.get(domain))
        rows.append(MatrixRow(domain, codes, "PAUSE" if codes else "OK"))
    summary = {"domains": len(rows), "paused": sum(r.action == "PAUSE" for r in rows),
               "ok": sum(r.action == "OK" for r in rows)}
    return DriftMatrix(tuple(rows), summary)
