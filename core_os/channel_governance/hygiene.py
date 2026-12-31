"""Public-hygiene scan: real domains, e-mail addresses, phone numbers and secret-looking values.

Only RFC 2606 / RFC 6761 reserved names pass (example.com/.net/.org and the .example, .test,
.invalid, .localhost TLDs). Findings name a kind and a location, never the matched value.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org"})
RESERVED_TLDS = frozenset({"example", "test", "invalid", "localhost"})
# Public TLDs we look for. A dotted token ending in one of these (or a reserved TLD) is a domain.
PUBLIC_TLDS = frozenset({
    "com", "net", "org", "io", "in", "co", "ai", "app", "dev", "uk", "us", "info", "biz", "me", "xyz",
    "cloud", "tech", "online", "site", "store", "shop", "email", "mail", "agency", "digital", "live",
})
_DOMAIN = re.compile(r"(?i)(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![\w-])")
_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,24})\b")
_PHONE = re.compile(r"\+\d{1,3}[\s-]?\d{6,12}\b")
_SECRETS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{20,}"),
    re.compile(r"\bsk-(?:live|proj|ant)-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:secret|token|password|passwd|api_key|apikey)\b\s*[=:]\s*['\"]?[A-Za-z0-9+/_\-]{20,}"),
)


def is_reserved(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return d in RESERVED_DOMAINS or any(d.endswith("." + r) for r in RESERVED_DOMAINS) \
        or d.rsplit(".", 1)[-1] in RESERVED_TLDS


def domains(text: str) -> list[str]:
    """Every domain-looking token (public or reserved TLD), lower-cased, in order."""
    out = []
    for m in _DOMAIN.finditer(text):
        tld = m.group(2).lower()
        if tld in PUBLIC_TLDS or tld in RESERVED_TLDS:
            out.append(m.group(1).lower())
    for m in _EMAIL.finditer(text):
        out.append(m.group(1).lower())
    return out


def scan_text(text: str, where: str = "text") -> list[str]:
    """Sanitized findings for one string: '<where>: <kind>'. Empty list = clean."""
    found: list[str] = []
    if any(not is_reserved(d) for d in domains(text)):
        found.append(f"{where}: non-reserved domain")
    if _PHONE.search(text):
        found.append(f"{where}: phone number")
    if any(p.search(text) for p in _SECRETS):
        found.append(f"{where}: secret-like value")
    return found


def walk_strings(node: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Yield (path, string) for every string key and value in a nested mapping / list."""
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if isinstance(k, str):
                yield p, k
            yield from walk_strings(v, p)
    elif isinstance(node, (list, tuple)):
        for i, v in enumerate(node):
            yield from walk_strings(v, f"{path}[{i}]")
    elif isinstance(node, str):
        yield path, node


def scan_doc(doc: Any, where: str) -> list[str]:
    out: list[str] = []
    for path, s in walk_strings(doc):
        out.extend(scan_text(s, f"{where}:{path}"))
    return sorted(set(out))
