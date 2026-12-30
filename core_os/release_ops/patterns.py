"""Public-readiness rules for the Master Shift scan. Findings carry rule, path and line only:
the matched text is never returned, printed or logged.

Personal names and other private terms are never written here. Pass them at run time through
SHIFT_DENY_TERMS (comma-separated) or a deny file kept outside the repository.
"""
from __future__ import annotations

import re
from typing import Iterable, Iterator

SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret:private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("secret:github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("secret:aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret:slack_token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{20,}")),
    ("secret:api_key", re.compile(r"\bsk-(?:live|proj|ant)-[A-Za-z0-9_\-]{20,}|\bAIza[0-9A-Za-z_\-]{35}")),
    ("secret:jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("secret:db_url_password",
     re.compile(r"postgres(?:ql)?://[^\s:/@]+:[^\s@]{6,}@(?!127\.0\.0\.1|localhost)")),
    ("secret:hardcoded_key", re.compile(
        r"(?i)\b[A-Z0-9_]*(?:MASTER_KEY(?:_V\d+)?|_TOKEN|API_KEY|SECRET|PASSWORD)\s*[=:]\s*['\"]?"
        r"(?!test-|example|changeme|\[REDACTED\])[A-Za-z0-9+/_\-]{24,}={0,2}")),
)
_TLDS = r"(?:[a-z]{2}|com|net|org|info|biz|dev|app|tech|xyz|site|online|email|mail)"
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@((?:[A-Za-z0-9\-]+\.)+" + _TLDS + r")(?![A-Za-z0-9\-])", re.I)
PHONE_IN = re.compile(r"(?<![0-9A-Za-z])(?:\+91[\s\-]?)?[6-9]\d{9}(?![0-9A-Za-z])")
URL_HOST = re.compile(r"https?://([A-Za-z0-9.\-]+)")
BARE_DOMAIN = re.compile(r"(?<![A-Za-z0-9.\-@/])((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
                         r"(?:com|in|io|net|org|co|dev|app|ai|tech|xyz|site|online))(?![A-Za-z0-9\-])")
DOC_SUFFIXES = {".md", ".txt", ".json", ".toml", ".yml", ".yaml", ".cfg", ".ini", ".rst"}
ALLOWED_HOSTS = (
    "example.com", "example.org", "example.net", "localhost", "127.0.0.1", "github.com", "githubusercontent.com",
    "pypi.org", "python.org", "npmjs.com", "npmjs.org", "cloudflare.com", "neon.tech", "anthropic.com",
    "claude.ai", "claude.com", "w3.org", "json-schema.org", "schema.org", "mozilla.org", "semver.org",
    "keepachangelog.com", "opensource.org", "shields.io", "opencollective.com",
)
RESERVED_TLDS = (".example", ".test", ".invalid", ".localhost")  # RFC 2606 / 6761: never real


def host_allowed(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in ALLOWED_HOSTS) or host.endswith(RESERVED_TLDS)


def scan_text(text: str, suffix: str, deny_terms: Iterable[str] = ()) -> Iterator[tuple[str, int]]:
    """Yield (rule, line_number) for every finding in one file's text."""
    terms = [t.strip().lower() for t in deny_terms if t and t.strip()]
    for n, line in enumerate(text.splitlines(), 1):
        for rule, pat in SECRET_RULES:
            if pat.search(line):
                yield rule, n
        if any(not host_allowed(m.group(1)) for m in EMAIL.finditer(line)):
            yield "pii:email", n
        if PHONE_IN.search(line):
            yield "pii:phone", n
        hosts = [m.group(1) for m in URL_HOST.finditer(line)]
        if suffix in DOC_SUFFIXES:
            hosts += [m.group(1) for m in BARE_DOMAIN.finditer(line)]
        if any(not host_allowed(h) for h in hosts):
            yield "domain:internal", n
        low = line.lower()
        if any(t in low for t in terms):
            yield "deny_term", n
