"""Last check before telemetry leaves the system: no contact data and no secrets, or no export at all.

Every key and every value is checked. The error names the place and the rule, never the text it found.
A refused export is the intended result of a false alarm.
"""
from __future__ import annotations

import math
import re
import unicodedata
from typing import Any

from ..errors import CoreOSError

MAX_DEPTH = 12
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]")
_ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})")
_PHONE = re.compile(r"(?<![A-Za-z0-9])\+?\(?\d(?:[\s().\-/]{0,3}\d){8,14}(?![A-Za-z0-9])")

RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE[ ]KEY", re.I)),
    ("BEARER_TOKEN", re.compile(r"\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}", re.I)),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("PROVIDER_KEY", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_|sk-|sk_live_|rk_live_|xox[abeoprs]-|AKIA|ASIA|AIza|"
                                r"ya29\.|glpat-|npm_|SG\.|EAA)[A-Za-z0-9_\-.]{8,}")),
    ("URL_CREDENTIALS", re.compile(r"[a-z][a-z0-9+.\-]*://[^\s/@]*:[^\s/@]*@", re.I)),
    ("SECRET_ASSIGNMENT", re.compile(r"(?:passw(?:or)?d|secret|token|api[_-]?key|master[_-]?key)[A-Z0-9_]*\s*[=:]\s*\S{6,}", re.I)),
    ("EMAIL", re.compile(r"[^\s@<>\"',;:]+\s*(?:@|\(at\)|\[at\])\s*[^\s@<>\"',;:]+\s*(?:\.|\(dot\)|\[dot\])\s*[^\s@<>\"',;:]{2,}", re.I)),
    ("HASH_OR_KEY", re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32,}(?![A-Fa-f0-9])")),
    ("OPAQUE_SECRET", re.compile(r"(?<![A-Za-z0-9+/_\-])(?=[A-Za-z0-9+/_\-]*\d)(?=[A-Za-z0-9+/_\-]*[a-z])"
                                 r"(?=[A-Za-z0-9+/_\-]*[A-Z])[A-Za-z0-9+/_\-]{32,}={0,2}")),
)
# A field with one of these names must not be in an export at all, whatever it holds.
_KEY_WORDS = {"email", "mail_address", "phone", "mobile", "whatsapp", "password", "passwd", "secret", "token", "cookie",
              "authorization", "credential", "credentials", "contact_hmac", "contact_key", "contact_ref", "private_key",
              "api_key", "prospect_key", "address", "first_name", "last_name", "full_name", "reviewer", "actor"}
_KEY_ENDINGS = ("_token", "_secret", "_password", "_email", "_phone", "_api_key", "_private_key")


class PiiLeakError(CoreOSError):
    """The payload holds something that must never be exported."""

    def __init__(self, path: str, rule: str) -> None:
        super().__init__(f"export refused at {path}: {rule}")
        self.path, self.rule = path, rule


def scan_text(text: str) -> str | None:
    """The first rule that matches, or None. Look-alike characters and simple URL escapes are undone first."""
    clean = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    clean = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), clean)
    if _ISO_TIME.fullmatch(clean):
        return None
    for name, pattern in RULES:
        if pattern.search(clean):
            return name
    # Times inside a sentence are not phone numbers. Other scripts' digits became ASCII only if NFKC maps them.
    digits = "".join(str(unicodedata.digit(c)) if c.isdigit() else c for c in _ISO_TIME.sub(" ", clean))
    return "PHONE" if _PHONE.search(digits) else None


def _key(key: Any, path: str) -> str:
    if not isinstance(key, str):
        raise PiiLeakError(path, "KEY_NOT_TEXT")
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower().replace("-", "_")
    if name in _KEY_WORDS or name.endswith(_KEY_ENDINGS):
        raise PiiLeakError(path, "FORBIDDEN_FIELD")
    rule = scan_text(key)
    if rule:  # the key itself is the leak, so it is not put into the path
        raise PiiLeakError(f"{path}.<key>", rule)
    return f"{path}.{key}"


def assert_clean(value: Any, path: str = "$", depth: int = 0) -> None:
    """Returns only when the whole payload is plain JSON and clean. Raises PiiLeakError otherwise."""
    if depth > MAX_DEPTH:
        raise PiiLeakError(path, "TOO_DEEP")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, dict):
        for k, v in value.items():
            assert_clean(v, _key(k, path), depth + 1)
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            assert_clean(v, f"{path}[{i}]", depth + 1)
    elif isinstance(value, str):
        rule = scan_text(value)
        if rule:
            raise PiiLeakError(path, rule)
    elif isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise PiiLeakError(path, "NOT_A_NUMBER")
        if abs(value) >= 1_000_000_000:  # ten digits: a phone number stored as a number looks like this
            raise PiiLeakError(path, "NUMBER_TOO_LONG")
    else:
        raise PiiLeakError(path, "UNSUPPORTED_TYPE")
