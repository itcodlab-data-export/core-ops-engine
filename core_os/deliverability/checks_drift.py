"""CD-09 weekly DNS drift + Cloudflare proxy blocker, CD-10 cold domain isolation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .profile import DomainProfile, Resolver, is_cloudflare_proxy, norm, registrable

DRIFT_MAX_AGE = timedelta(days=7)


def snapshot(p: DomainProfile, r: Resolver) -> dict[str, tuple[str, ...]]:
    """The mail-relevant DNS answers, sorted, as a comparable fingerprint."""
    cold = norm(p.cold_domain)
    names = {"txt:" + cold: r.txt(cold), "txt:_dmarc." + cold: r.txt(f"_dmarc.{cold}"), "mx:" + cold: r.mx(cold)}
    for sel in p.dkim_selectors:
        key = f"{norm(sel)}._domainkey.{cold}"
        names["txt:" + key] = r.txt(key)
    if p.tracking_host:
        names["cname:" + norm(p.tracking_host)] = r.cname(norm(p.tracking_host))
    return {k: tuple(sorted(v)) for k, v in names.items()}


def mail_hosts(p: DomainProfile, r: Resolver) -> list[str]:
    cold = norm(p.cold_domain)
    hosts = [norm(h) for h in r.mx(cold) if norm(h)]
    hosts += [f"{pre}.{cold}" for pre in p.bulk_prefixes] + [norm(b) for b in p.bulk_domains]
    return sorted(set(hosts))


def cd09_drift_and_proxy(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    for host in mail_hosts(p, r):
        proxied = [ip for ip in r.a(host) if is_cloudflare_proxy(ip)]
        if proxied:
            return False, f"{host} is behind the Cloudflare proxy (orange cloud): set the mail record to DNS only"
    if p.baseline is None or p.baseline_taken_at is None:
        return False, "no DNS baseline recorded yet"
    now = p.now or datetime.now(timezone.utc)
    if now - p.baseline_taken_at > DRIFT_MAX_AGE:
        return False, "DNS baseline older than 7 days: weekly re-check is due"
    current = snapshot(p, r)
    base = {k: tuple(sorted(v)) for k, v in p.baseline.items()}
    changed = sorted(k for k in set(current) | set(base) if current.get(k) != base.get(k))
    if changed:
        return False, f"DNS drift since baseline: {', '.join(changed)}"
    return True, "no DNS drift, no proxied mail record"


def cd10_cold_isolation(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    cold, primary = norm(p.cold_domain), norm(p.primary_domain)
    if not primary:
        return False, "primary (brand) domain must be configured"
    if registrable(cold) == registrable(primary):
        return False, "cold domain shares the registrable primary domain"
    for host in (p.tracking_host, p.tracking_target):
        if host and registrable(host) == registrable(primary):
            return False, "cold tracking points at the primary domain"
    for sel in p.dkim_selectors:
        cold_key = set(r.txt(f"{norm(sel)}._domainkey.{cold}"))
        if cold_key and cold_key & set(r.txt(f"{norm(sel)}._domainkey.{primary}")):
            return False, f"DKIM key {sel} is reused from the primary domain"
    for bulk in p.bulk_domains:
        if registrable(bulk) == registrable(cold):
            continue
        if registrable(bulk) != registrable(primary):
            return False, f"bulk stream {norm(bulk)} is on neither the cold nor the primary domain"
    return True, "cold domain isolated from the primary domain"
