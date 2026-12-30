"""CD-01 SPF, CD-02 DKIM, CD-03 DMARC. Each check returns (passed, detail)."""
from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .profile import DomainProfile, Resolver, norm, tags

SPF_MAX_LOOKUPS = 10  # spec: lookup count must stay strictly below 10
LOOKUP_MECHS = {"a", "mx", "ptr", "exists"}
MIN_DKIM_BITS = 2048


def _spf_records(resolver: Resolver, domain: str) -> list[str]:
    return [r for r in resolver.txt(domain) if r.strip().lower().startswith("v=spf1")]


def _spf_lookups(resolver: Resolver, domain: str, seen: set[str], depth: int) -> int:
    if depth > 10 or domain in seen:
        raise ValueError("SPF include loop or depth over 10")
    seen.add(domain)
    recs = _spf_records(resolver, domain)
    if len(recs) != 1:
        raise ValueError(f"{domain}: expected 1 SPF record, found {len(recs)}")
    count = 0
    for term in recs[0].split()[1:]:
        t = term.lower().lstrip("+-~?")
        if t.startswith("redirect="):
            count += 1 + _spf_lookups(resolver, norm(t.split("=", 1)[1]), seen, depth + 1)
        elif t.startswith("include:"):
            count += 1 + _spf_lookups(resolver, norm(t.split(":", 1)[1]), seen, depth + 1)
        elif t.split(":", 1)[0].split("/", 1)[0] in LOOKUP_MECHS:
            count += 1
    return count


def cd01_spf(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    domain = norm(p.cold_domain)
    recs = _spf_records(r, domain)
    if len(recs) != 1:
        return False, f"expected exactly 1 SPF record, found {len(recs)}"
    terms = recs[0].lower().split()
    if any(t in ("+all", "all", "?all") for t in terms):
        return False, "SPF ends in a permissive all"
    if not any(t in ("-all", "~all") for t in terms) and not any(t.startswith("redirect=") for t in terms):
        return False, "SPF has no -all / ~all"
    try:
        n = _spf_lookups(r, domain, set(), 0)
    except ValueError as exc:
        return False, str(exc)
    if n >= SPF_MAX_LOOKUPS:
        return False, f"SPF needs {n} DNS lookups (must be < {SPF_MAX_LOOKUPS})"
    return True, f"SPF ok, {n} lookups"


def _rsa_bits(p_value: str) -> int | None:
    try:
        key = load_der_public_key(base64.b64decode(p_value, validate=True))
    except ValueError:
        return None
    return key.key_size if isinstance(key, rsa.RSAPublicKey) else None


def cd02_dkim(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    if not p.dkim_selectors:
        return False, "no DKIM selector configured"
    strong = []
    for sel in p.dkim_selectors:
        recs = [tags(t) for t in r.txt(f"{norm(sel)}._domainkey.{norm(p.cold_domain)}")]
        recs = [t for t in recs if t.get("v", "DKIM1") == "DKIM1" and t.get("p")]
        if len(recs) != 1:
            return False, f"selector {sel}: expected 1 DKIM key, found {len(recs)}"
        if recs[0].get("k", "rsa") != "rsa":
            return False, f"selector {sel}: needs an RSA key of {MIN_DKIM_BITS} bits"
        bits = _rsa_bits(recs[0]["p"])
        if bits is None or bits < MIN_DKIM_BITS:
            return False, f"selector {sel}: RSA key {bits or 'unreadable'} bits (< {MIN_DKIM_BITS})"
        strong.append(sel)
    return True, f"DKIM ok: {','.join(strong)}"


def cd03_dmarc(p: DomainProfile, r: Resolver) -> tuple[bool, str]:
    recs = [tags(t) for t in r.txt(f"_dmarc.{norm(p.cold_domain)}") if t.strip().lower().startswith("v=dmarc1")]
    if len(recs) != 1:
        return False, f"expected exactly 1 DMARC record, found {len(recs)}"
    policy = recs[0].get("p", "").lower()
    if policy not in ("quarantine", "reject"):
        return False, f"DMARC p={policy or 'missing'}: graduation to ACTIVE needs quarantine or reject"
    if recs[0].get("pct", "100") != "100":
        return False, "DMARC pct must be 100"
    return True, f"DMARC p={policy}"
