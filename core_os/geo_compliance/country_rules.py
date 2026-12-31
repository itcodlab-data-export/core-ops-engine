"""Canonical country normalizer and the fail-closed country allowlist (M1..M5 + Z1 + B2 + MA4).

Only US, IN and UK may be contacted. Everything else, including an unknown or empty country,
goes to COUNTRY_BLOCKED_HOLD. A recipient domain whose country-code TLD points to a blocked
country (.ca, .de, .at, .ch, .ae, ...) is held even when the country field says otherwise.
"""
from __future__ import annotations

import re

ALLOWED_COUNTRIES = frozenset({"US", "IN", "UK"})
ALLOWED, BLOCKED_HOLD = "ALLOWED", "COUNTRY_BLOCKED_HOLD"
_ALIASES = {
    "IN": ("in", "ind", "india", "bharat", "republic of india"),
    "US": ("us", "usa", "u.s.", "u.s.a.", "united states", "united states of america", "america"),
    "UK": ("uk", "gb", "gbr", "u.k.", "united kingdom", "great britain", "britain", "england", "scotland", "wales",
           "northern ireland"),
    "CA": ("ca", "can", "canada"),
    "DE": ("de", "deu", "germany", "deutschland"),
    "AT": ("at", "aut", "austria"),
    "CH": ("ch", "che", "switzerland"),
    "AE": ("ae", "are", "uae", "united arab emirates"),
    "AU": ("au", "aus", "australia"),
    "FR": ("fr", "fra", "france"),
    "SG": ("sg", "sgp", "singapore"),
}
_LOOKUP = {alias: code for code, aliases in _ALIASES.items() for alias in aliases}
_CCTLD = {"in": "IN", "uk": "UK", "us": "US", "ca": "CA", "de": "DE", "at": "AT", "ch": "CH", "ae": "AE",
          "au": "AU", "fr": "FR", "sg": "SG", "eu": "EU", "nl": "NL", "ie": "IE", "it": "IT", "es": "ES",
          "jp": "JP", "cn": "CN", "br": "BR", "nz": "NZ", "za": "ZA"}
_GENERIC_TLDS = frozenset({"com", "net", "org", "io", "co", "biz", "info", "dev", "app", "ai", "tech", "xyz"})


def normalize_country(raw: object) -> str | None:
    """ISO-2 style code ("UK" for Great Britain), or None when it cannot be read."""
    if not isinstance(raw, str):
        return None
    key = re.sub(r"\s+", " ", raw.strip().lower())
    if key in _LOOKUP:
        return _LOOKUP[key]
    if re.fullmatch(r"[a-z]{2}", key):
        return key.upper()
    return None


def country_from_domain(domain: object) -> str | None:
    """Country implied by the domain's country-code TLD; None for .com and other generic TLDs."""
    if not isinstance(domain, str) or "." not in domain:
        return None
    tld = domain.strip().lower().rstrip(".").rsplit(".", 1)[1]
    if tld in _GENERIC_TLDS:
        return None
    return _CCTLD.get(tld, tld.upper() if len(tld) == 2 else None)


def country_gate(country_raw: object, recipient_domain: object = None) -> tuple[str, str | None]:
    """(ALLOWED | COUNTRY_BLOCKED_HOLD, resolved country). Fail closed on any doubt."""
    country = normalize_country(country_raw)
    by_domain = country_from_domain(recipient_domain)
    if by_domain is not None and by_domain not in ALLOWED_COUNTRIES:
        return BLOCKED_HOLD, by_domain
    if country is None:
        country = by_domain
    if country is None or country not in ALLOWED_COUNTRIES:
        return BLOCKED_HOLD, country
    if by_domain is not None and by_domain != country:
        return BLOCKED_HOLD, country  # the field and the domain disagree: hold for review
    return ALLOWED, country
