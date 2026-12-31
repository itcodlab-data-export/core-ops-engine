"""Outbound gate: no contact data, real host or secret may reach the cache.

It blocks, it does not mask: a snapshot with a finding is a bug upstream and is not published at all.
Findings hold the rule and the position, never the value.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterator

from . import patterns as p
from .errors import SensitiveDataError

MAX_DEPTH = 24
_SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,39}")
_PERCENT = re.compile(r"%([0-7][0-9A-Fa-f])")
_BLOCKED_KEYS = re.compile(
    r"(?:^|_)(?:password|passwd|secret|token|authorization|cookie|dsn|api_?key|private_?key|e_?mail|phone|mobile|whatsapp)$")
# Shapes that are safe and would otherwise look like a phone number or a host.
_NEUTRAL = re.compile(
    r"\b\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d{1,9})?)?(?:Z|[+-]\d\d:?\d\d)?)?(?![\w-])"
    r"|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[0-9a-f]{64}\b|\b[0-9a-f]{40}\b"
    r"|(?<![\w./-])(?:core_os|contracts|migrations|tools|apps)/[\w/-]+\.(?:py|json|sql|ts)(?![\w./-])", re.I)


@dataclass(frozen=True)
class Finding:
    rule: str
    where: str

    def __str__(self) -> str:
        return f"{self.rule} at {self.where}"


def _views(text: str) -> tuple[str, ...]:
    """The text as written and as a reader would see it (full-width, zero-width and %40 tricks undone)."""
    plain = unicodedata.normalize("NFKC", text)
    plain = "".join(c for c in plain if unicodedata.category(c) != "Cf")
    bare = "".join(c for c in plain if not unicodedata.category(c).startswith("M"))  # Indic vowel signs split a host name
    return tuple(dict.fromkeys((text, plain, bare, _PERCENT.sub(lambda m: chr(int(m[1], 16)), plain))))


def text_rules(text: str) -> set[str]:
    """Names of all rules this text breaks."""
    found: set[str] = set()
    for view in _views(text):
        found |= {name for name, pattern in p.SECRETS.items() if pattern.search(view)}
        if p.DSN.search(view):
            found.add("dsn")
        if any(not p.is_reserved(m.group(1)) for m in p.EMAIL.finditer(view)):
            found.add("email")
        rest = _NEUTRAL.sub(" ", view)
        if any(not p.is_reserved(m.group(1)) for m in p.HOST.finditer(rest)):
            found.add("real_domain")
        if p.PHONE.search(rest):
            found.add("phone")
    return found


def _walk(value: Any, where: str, depth: int) -> Iterator[Finding]:
    if depth > MAX_DEPTH:
        yield Finding("too_deep", where)
    elif isinstance(value, dict):
        for n, (key, child) in enumerate(value.items()):
            rules = text_rules(key) if isinstance(key, str) else {"key_type"}
            safe = not rules and _SAFE_KEY.fullmatch(str(key))
            here = f"{where}.{key}" if safe else f"{where}.<key {n}>"  # a key can itself be the leak
            yield from (Finding(r, here) for r in sorted(rules))
            if isinstance(key, str) and _BLOCKED_KEYS.search(key.lower().replace("-", "_")):
                yield Finding("blocked_key", here)
            yield from _walk(child, here, depth + 1)
    elif isinstance(value, (list, tuple)):
        for n, child in enumerate(value):
            yield from _walk(child, f"{where}[{n}]", depth + 1)
    elif isinstance(value, str):
        yield from (Finding(r, where) for r in sorted(text_rules(value)))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        # A phone number stored as a number. Epoch milliseconds are fine under a *_ms key.
        if 10**9 <= abs(value) < 10**15 and not where.endswith("_ms"):
            yield Finding("phone", where)
    elif value is not None and not isinstance(value, bool):
        yield Finding("value_type", where)


def scan(data: Any) -> tuple[Finding, ...]:
    return tuple(_walk(data, "$", 0))


def assert_clean(data: Any) -> None:
    findings = scan(data)
    if findings:
        raise SensitiveDataError(findings)
