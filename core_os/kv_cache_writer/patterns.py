"""What must never leave through the cache. Shared by the scrubber and the patch validator.

Literals are split so that this file passes the repository's own leak scan.
"""
from __future__ import annotations

import re

_B = r"(?<![A-Za-z0-9])"
SECRETS = {
    "google_api_key": re.compile(_B + r"AIza[\w-]{8,}"),
    "google_oauth": re.compile(_B + r"(?:GOCSPX-|ya29\.)[\w-]{8,}"),
    "github_token": re.compile(_B + r"(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}"),
    "sk_key": re.compile(_B + r"sk[-_][A-Za-z0-9][\w-]{7,}"),
    "aws_key": re.compile(_B + r"A[KS]IA[0-9A-Z]{8,}"),
    "slack_token": re.compile(_B + r"xox[abeoprs]-[A-Za-z0-9-]{8,}"),
    "npm_token": re.compile(_B + r"npm_[A-Za-z0-9]{30,}"),
    "neon_key": re.compile(_B + r"napi_[a-z0-9]{20,}"),
    "meta_token": re.compile(_B + r"EAA[A-Za-z0-9]{40,}"),
    "bot_token": re.compile(_B + r"\d{8,10}:AA[\w-]{30,}"),
    "jwt": re.compile(_B + r"eyJ[\w-]{8,}\.eyJ[\w-]{8,}"),
    "private_key": re.compile(r"BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY"),
    "auth_header": re.compile(r"\b(?:bearer|basic)\s+[A-Za-z0-9+/_.=-]{12,}", re.I),
    "assigned_secret": re.compile(r"\b(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S{6,}", re.I),
}
DSN = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/@'\"]*:[^\s/@'\"]*@|\b(?:postgres(?:ql)?|rediss?|mysql|mongodb)"
                 r"(?:\+\w+)?://[^\s'\"]+", re.I)
EMAIL = re.compile(r"[\w.%+-]+@((?:[\w-]+\.)+[^\W\d_]{2,})")
HOST = re.compile(r"(?<![\w@-])((?:[\w-]+\.)+[^\W\d_]{2,})(?![\w-])")
PHONE = re.compile(r"(?<![\w.])\+?\(?\d(?:[ ().-]{0,2}\d){9,14}(?!\w|\.\d)")

RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")  # RFC 2606
RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}
# Source code is full of `name.attr`, so there only these endings count as a domain.
COMMON_TLDS = {"com", "org", "net", "io", "dev", "app", "in", "co", "ai", "me", "biz", "info", "xyz", "online", "site",
               "tech", "cloud", "store", "shop", "uk", "us", "eu", "de", "agency", "digital"}


def is_reserved(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host.endswith(RESERVED_SUFFIXES) or ".".join(host.split(".")[-2:]) in RESERVED_DOMAINS
