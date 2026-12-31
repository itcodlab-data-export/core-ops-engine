"""Take a comparable snapshot of one domain's mail-critical DNS through an injected resolver."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

SPF_LIMIT = 10  # 10 or more DNS lookups = SPF PermError at receivers
LOOKUP_MECHS = {"a", "mx", "ptr", "exists"}


class DnsResolver(Protocol):
    def txt(self, name: str) -> list[str]: ...
    def cname(self, name: str) -> list[str]: ...
    def a(self, name: str) -> list[str]: ...
    def mx(self, name: str) -> list[str]: ...


@dataclass(frozen=True)
class MonitoredDomain:
    domain: str
    dkim_selectors: tuple[str, ...]
    mailboxes: tuple[str, ...]  # account ids sending from this domain
    region: str
    tracking_host: str | None = None
    mail_hosts: tuple[str, ...] = ()  # extra mail A / CNAME hosts to watch, e.g. a bulk subdomain


@dataclass(frozen=True)
class DnsSnapshot:
    domain: str
    taken_at: datetime
    mx: tuple[str, ...]
    spf: str | None
    spf_lookups: int | None  # None = PermError (loop, duplicate or missing include)
    spf_networks: tuple[str, ...]
    dkim_bits: dict[str, int] = field(default_factory=dict)
    dmarc_policy: str | None = None
    tracking_cname: tuple[str, ...] = ()
    host_ips: dict[str, tuple[str, ...]] = field(default_factory=dict)
    host_cnames: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _norm(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _one(records: list[str], prefix: str) -> str | None:
    hits = [r.strip() for r in records if r.strip().lower().startswith(prefix)]
    return hits[0] if len(hits) == 1 else None


def tags(record: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in record.split(";"):
        k, sep, v = part.partition("=")
        if sep:
            out[k.strip().lower()] = "".join(v.split())
    return out


def spf_lookups(r: DnsResolver, domain: str, seen: set[str] | None = None, depth: int = 0) -> int | None:
    seen = set() if seen is None else seen
    if depth > 10 or domain in seen:
        return None
    seen.add(domain)
    rec = _one(r.txt(domain), "v=spf1")
    if rec is None:
        return None
    count = 0
    for term in rec.split()[1:]:
        t = term.lower().lstrip("+-~?")
        if t.startswith(("include:", "redirect=")):
            sub = spf_lookups(r, _norm(t.split(":" if t.startswith("include:") else "=", 1)[1]), seen, depth + 1)
            if sub is None:
                return None
            count += 1 + sub
        elif t.split(":", 1)[0].split("/", 1)[0] in LOOKUP_MECHS:
            count += 1
    return count


def rsa_bits(dkim_record: str | None) -> int:
    if not dkim_record:
        return 0
    t = tags(dkim_record)
    if t.get("k", "rsa") != "rsa" or not t.get("p"):
        return 0
    try:
        key = load_der_public_key(base64.b64decode(t["p"], validate=True))
    except ValueError:
        return 0
    return key.key_size if isinstance(key, rsa.RSAPublicKey) else 0


def take_snapshot(r: DnsResolver, d: MonitoredDomain, now: datetime) -> DnsSnapshot:
    """Resolver errors propagate: the caller treats a failed snapshot as critical (fail closed)."""
    dom = _norm(d.domain)
    mx = tuple(sorted(_norm(h) for h in r.mx(dom)))
    spf = _one(r.txt(dom), "v=spf1")
    nets = tuple(sorted(t.split(":", 1)[1] for t in (spf or "").lower().split() if t.startswith(("ip4:", "ip6:"))))
    dkim = {s: rsa_bits(_one(r.txt(f"{_norm(s)}._domainkey.{dom}"), "v=dkim1")) for s in d.dkim_selectors}
    dmarc = _one(r.txt(f"_dmarc.{dom}"), "v=dmarc1")
    hosts = sorted({h for h in mx if h} | {_norm(h) for h in d.mail_hosts})
    return DnsSnapshot(
        domain=dom, taken_at=now, mx=mx, spf=spf, spf_lookups=spf_lookups(r, dom) if spf else None,
        spf_networks=nets, dkim_bits=dkim, dmarc_policy=tags(dmarc).get("p", "").lower() if dmarc else None,
        tracking_cname=tuple(sorted(_norm(c) for c in r.cname(_norm(d.tracking_host)))) if d.tracking_host else (),
        host_ips={h: tuple(sorted(r.a(h))) for h in hosts},
        host_cnames={h: tuple(sorted(_norm(c) for c in r.cname(h))) for h in hosts})
