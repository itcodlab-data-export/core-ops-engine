"""CD-04 stream split, CD-05 tracking CNAME, CD-06 reverse DNS, CD-07 MTA-STS, CD-08 MX."""
from __future__ import annotations

from .profile import DomainProfile, Resolver, norm, tags


def _is_sub(name: str, parent: str) -> bool:
    return norm(name).endswith("." + norm(parent))


def cd04_stream_split(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    cold = norm(p.cold_domain)
    prefixes = {x.lower() for x in p.bulk_prefixes}
    if cold.split(".")[0] in prefixes:
        return False, "cold domain sits on a bulk / transactional prefix"
    for bulk in map(norm, p.bulk_domains):
        if bulk == cold or _is_sub(bulk, cold) or _is_sub(cold, bulk):
            return False, f"bulk / transactional stream {bulk} shares the cold domain"
        if bulk.split(".")[0] not in prefixes:
            return False, f"bulk / transactional stream {bulk} must use a {'/'.join(sorted(prefixes))} subdomain"
    if not p.bulk_domains:
        return True, "no bulk / transactional stream on this domain"
    return True, f"streams split: {len(p.bulk_domains)} bulk / transactional subdomain(s)"


def cd05_tracking_cname(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    if p.extra.get("tracking") == "disabled" and not p.tracking_host:
        return True, "open / click tracking disabled"
    if not p.tracking_host or not p.tracking_target:
        return False, "custom tracking host and target must be configured (or tracking disabled)"
    host = norm(p.tracking_host)
    if not _is_sub(host, p.cold_domain):
        return False, "tracking host must be a subdomain of the cold domain"
    names = [norm(c) for c in r.cname(host)]
    if names != [norm(p.tracking_target)]:
        return False, f"tracking CNAME is {names or 'missing'}, expected the configured target"
    return True, "custom tracking CNAME ok"


def cd06_reverse_dns(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    if not p.sending_ips:
        return False, "no sending IPs configured"
    for ip in p.sending_ips:
        names = [norm(n) for n in r.ptr(ip)]
        if not names:
            return False, f"{ip}: no PTR record"
        if not any(ip in r.a(n) for n in names):
            return False, f"{ip}: PTR does not resolve back to the IP (forward-confirmed rDNS failed)"
    return True, f"forward-confirmed rDNS ok for {len(p.sending_ips)} IP(s)"


def cd07_mta_sts(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    cold = norm(p.cold_domain)
    sts = [tags(t) for t in r.txt(f"_mta-sts.{cold}") if t.strip().lower().startswith("v=stsv1")]
    if len(sts) != 1 or not sts[0].get("id"):
        return False, "MTA-STS TXT (v=STSv1; id=...) missing or duplicated"
    rpt = [tags(t) for t in r.txt(f"_smtp._tls.{cold}") if t.strip().lower().startswith("v=tlsrptv1")]
    if len(rpt) != 1 or not rpt[0].get("rua"):
        return False, "TLS-RPT TXT (v=TLSRPTv1; rua=...) missing"
    return True, "MTA-STS and TLS-RPT published"


def cd08_mx(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    hosts = [norm(h) for h in r.mx(norm(p.cold_domain))]
    if not hosts or hosts == [""]:
        return False, "no MX (replies and bounces would be lost)"
    for h in hosts:
        if not h:
            return False, "null MX published"
        if not r.a(h):
            return False, f"MX host {h} does not resolve"
    return True, f"{len(hosts)} MX host(s) resolve"
