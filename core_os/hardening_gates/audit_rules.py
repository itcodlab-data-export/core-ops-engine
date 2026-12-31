"""Text rules for the pre-shift audit. A finding is (rule, line) only: the matched text is never
returned. Real hosts are anything outside RFC 2606 / 6761 reserved names and a short list of
public infrastructure hosts (code hosting, package registries, standards bodies).
Personal names and other private terms are never written here; they come in at run time."""
from __future__ import annotations

import re
from typing import Iterable, Iterator

from .scrubber import EMAIL, PHONE, SECRETS

RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")
RESERVED_HOSTS = ("example.com", "example.org", "example.net", "localhost", "127.0.0.1")
INFRA_HOSTS = ("github.com", "githubusercontent.com", "pypi.org", "python.org", "npmjs.com", "npmjs.org",
               "cloudflare.com", "workers.dev", "neon.tech", "anthropic.com", "claude.ai", "claude.com", "w3.org",
               "json-schema.org", "schema.org", "mozilla.org", "semver.org", "keepachangelog.com", "opensource.org",
               "shields.io", "opencollective.com", "rfc-editor.org", "ietf.org")
DOC_SUFFIXES = frozenset({".md", ".txt", ".rst", ".toml", ".yml", ".yaml", ".json", ".cfg", ".ini"})
_URL_HOST = re.compile(r"(?i)\b(?:https?|wss?)://([a-z0-9.\-]+)")
_BARE = re.compile(r"(?<![A-Za-z0-9.\-@/])((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
                   r"(?:com|in|io|net|org|co|dev|app|ai|tech|xyz|site|online|uk|us))(?![A-Za-z0-9\-])")
_DB_PASSWORD = re.compile(r"(?i)(postgres(?:ql)?|mysql|redis|amqp)://[^\s:/@]+:[^\s@]{4,}@(?!127\.0\.0\.1|localhost)")
_KEY_ASSIGN = re.compile(r"(?i)\b[A-Z0-9_]*(MASTER_KEY(?:_V\d+)?|_TOKEN|API_KEY|_SECRET|PASSWORD)\s*[=:]\s*['\"]?"
                         r"(?!test-|example|changeme|\[REDACTED\])[A-Za-z0-9+/_\-]{24,}={0,2}")


def host_allowed(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h.endswith(RESERVED_SUFFIXES):
        return True
    return any(h == a or h.endswith("." + a) for a in RESERVED_HOSTS + INFRA_HOSTS)


def hosts_in_line(line: str, suffix: str) -> list[str]:
    hosts = [m.group(1) for m in _URL_HOST.finditer(line)] + [m.group(0).rsplit("@", 1)[1] for m in EMAIL.finditer(line)]
    if suffix in DOC_SUFFIXES:
        hosts += [m.group(1) for m in _BARE.finditer(line)]
    return hosts


def scan_text(text: str, suffix: str, deny_terms: Iterable[str] = ()) -> Iterator[tuple[str, int]]:
    terms = [t.strip().lower() for t in deny_terms if t and t.strip()]
    for n, line in enumerate(text.splitlines(), 1):
        if any(p.search(line) for p in SECRETS) or _DB_PASSWORD.search(line) or _KEY_ASSIGN.search(line):
            yield "secret", n
        emails = [m for m in EMAIL.finditer(line)]
        if any(not host_allowed(m.group(0).rsplit("@", 1)[1]) for m in emails):
            yield "pii:email", n
        if PHONE.search(line):
            yield "pii:phone", n
        if any(not host_allowed(h) for h in hosts_in_line(line, suffix)):
            yield "domain:real", n
        low = line.lower()
        if any(t in low for t in terms):
            yield "deny_term", n
