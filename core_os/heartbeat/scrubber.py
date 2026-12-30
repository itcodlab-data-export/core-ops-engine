"""Pre-send PII and secret scan. It blocks the text instead of masking it, and never echoes what it found."""
from __future__ import annotations

import re
import unicodedata

from ..errors import CoreOSError
from ..secret_broker import redact


class AlertPiiLeakError(CoreOSError):
    """Outgoing alert text holds personal data or a secret. Nothing was sent."""


PATTERNS = (
    ("email address", re.compile(r"[^\s@<>]+\s?@\s?[^\s@<>]+\.[^\s@<>]{2,}")),
    ("phone number", re.compile(r"(?<![\d.])\+?\(?\d(?:[\s().-]{0,2}\d){9,14}(?!\d)")),
    ("bearer token", re.compile(r"(?i)\b(?:bearer|authorization)\b[\s:=]+\S{6,}")),
    ("connection string", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/]*@|\b(?:postgres(?:ql)?|mysql|redis|mongodb)\S*://")),
    ("credential", re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|token|_key(?:_v\d+)?)\s*[=:]\s*\S+")),
    ("key", re.compile(r"-----BEGIN|\bgh[pousr]_\w{10,}|\bgithub_pat_\w+|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bAIza[\w-]{20,}"
                       r"|\bsk-[\w-]{10,}|\bxox[abpr]-[\w-]{8,}|\blease_[\w-]{10,}|\beyJ[\w-]{8,}\.[\w-]+")),
    ("long random string", re.compile(r"[A-Za-z0-9+/_=-]{32,}")),
)


def assert_clean(text: str) -> None:
    """Raise if the text, or its look-alike / zero-width-stripped form, matches any pattern."""
    plain = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    for label, pattern in PATTERNS:
        if pattern.search(plain) or pattern.search(text):
            raise AlertPiiLeakError(f"alert blocked: it contains a {label}")
    if redact(plain) != plain:
        raise AlertPiiLeakError("alert blocked: it contains a loaded secret")
