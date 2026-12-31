"""Greeting / name sanitizer (CQ1) and audit-fact -> plain English translator (CQ2).

Names: honorifics (Dr, Mr, Ms, Prof...) are dropped, ALL CAPS or all-lower names get title
case, and role words (Info, Admin, Sales, Team, Support...) are never used as a name. Anything
doubtful falls back to "Hi there,".

Facts: only known, validated Website_Audit_Fact types become one plain sentence. An unknown
type or a bad value returns None, so a raw key=value string can never reach the copy.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Mapping

FALLBACK_GREETING = "Hi there,"
HONORIFICS = frozenset({"dr", "mr", "mrs", "ms", "miss", "mx", "prof", "professor", "sir", "madam", "shri", "smt",
                        "er", "adv", "ca"})
ROLE_TOKENS = frozenset({
    "info", "admin", "administrator", "sales", "team", "support", "contact", "hello", "hi", "office", "marketing",
    "hr", "billing", "accounts", "account", "noreply", "no-reply", "enquiry", "enquiries", "inquiry", "help",
    "service", "services", "customer", "care", "webmaster", "postmaster", "mail", "reception", "careers", "jobs",
    "media", "press", "owner", "manager", "director", "founder", "ceo", "user", "test", "unknown", "na", "n/a",
    "none", "null", "sir/madam",
})
_SPLIT = re.compile(r"[\s,;:/|]+")
_EDGE = re.compile(r"^[^\w'-]+|[^\w'-]+$", re.UNICODE)


def _letters_only(token: str) -> bool:
    core = token.replace("-", "").replace("'", "")
    return bool(core) and all(unicodedata.category(c).startswith("L") for c in core)


def _fix_case(token: str) -> str:
    if token.isupper() or token.islower():
        return "-".join("'".join(p[:1].upper() + p[1:].lower() for p in part.split("'")) for part in token.split("-"))
    return token


def clean_first_name(raw: Any) -> str | None:
    """A safe first name, or None when the field is not clearly a person's name."""
    if not isinstance(raw, str):
        return None
    tokens = [_EDGE.sub("", t) for t in _SPLIT.split(raw.strip())]
    tokens = [t for t in tokens if t]
    while tokens and tokens[0].lower().rstrip(".") in HONORIFICS:
        tokens.pop(0)
    if not tokens:
        return None
    first = tokens[0].rstrip(".")
    if first.lower() in ROLE_TOKENS or not _letters_only(first) or not 2 <= len(first) <= 30:
        return None
    return _fix_case(first)


def greeting(raw_name: Any) -> str:
    name = clean_first_name(raw_name)
    return f"Hi {name}," if name else FALLBACK_GREETING


def _num(v: Any, lo: float, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        return None
    return v


def _speed(f: Mapping[str, Any]) -> str | None:
    s = _num(f.get("seconds"), 0.5, 120)
    return None if s is None else f"your homepage takes about {round(s)} seconds to load on a phone"


def _broken(f: Mapping[str, Any]) -> str | None:
    n = _num(f.get("count"), 1, 10_000)
    if n is None or int(n) != n:
        return None
    return "one link on your site leads to an error page" if n == 1 else f"{int(n)} links on your site lead to error pages"


def _copyright(f: Mapping[str, Any]) -> str | None:
    y = _num(f.get("year"), 1990, 2100)
    return None if y is None or int(y) != y else f"the footer of your site still shows {int(y)}"


_FIXED = {
    "missing_meta_description": "a few of your main pages have no search description",
    "no_https": "your site does not load over a secure https connection",
    "no_mobile_viewport": "your site is not set up for phone screens",
    "missing_contact_form": "there is no contact form on your site",
}
_BUILDERS = {"slow_page_speed": _speed, "broken_links": _broken, "outdated_copyright": _copyright}


def fact_to_english(fact: Any) -> str | None:
    """One natural sentence for a Website_Audit_Fact, or None (never the raw structure)."""
    if not isinstance(fact, Mapping):
        return None
    kind = fact.get("type")
    if kind in _FIXED:
        text = _FIXED[kind]
    elif kind in _BUILDERS:
        text = _BUILDERS[kind](fact)
    else:
        return None
    if text is None or any(ch in text for ch in "={}_[]"):
        return None
    return text
