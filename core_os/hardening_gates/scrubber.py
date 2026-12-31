"""PII / secret scrubber that runs before any export, log line or alert.

Strings: emails -> [EMAIL], phone-like numbers (10+ digits) -> [PHONE], tokens / keys / DSN
passwords -> [SECRET], plus every secret the PR #1 broker has registered. Mappings: values
under sensitive keys (password, token, secret, api_key, authorization, cookie, ...) become
[REDACTED] whatever they hold. Nested lists / dicts are walked; nothing is mutated in place.
`safe_alert()` scrubs, then hands the event to the telemetry port.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from .. import secret_broker

EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+(?:[A-Za-z]{2}|com|net|org|info|biz|dev|app|io|tech|"
                   r"xyz|site|online|email|mail|test|example|invalid|localhost)(?![A-Za-z0-9\-])")
# Phone shapes: +country international, Indian 10-digit mobile, US (xxx) xxx-xxxx. Dates, versions and
# epoch timestamps do not match.
PHONE = re.compile(r"(?<![\w.+-])\+\d{1,3}[\s-]?\(?\d{2,5}\)?(?:[\s-]?\d{2,5}){1,3}(?![\w.-])"
                   r"|(?<![\w.+-])(?:0|91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?![\w.-])"
                   r"|(?<![\w.+-])\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\w.-])")
SECRETS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)\bbearer\s+(?=[A-Za-z0-9._\-~+/]*\d)(?=[A-Za-z0-9._\-~+/]*[A-Za-z])[A-Za-z0-9._\-~+/]{20,}=*"),
    re.compile(r"\blease_[A-Za-z0-9_\-]{20,}|\bgrant_[A-Za-z0-9_\-]{20,}"),
)
_KV_SECRET = re.compile(r"(?i)\b((?:access_|refresh_|api_|auth_)?(?:token|secret|password|passwd|pwd|api[_-]?key|"
                        r"authorization|cookie|session))(\s*[=:]\s*)(['\"]?)[^\s'\",;&]+")
_DSN = re.compile(r"(?i)((?:postgres(?:ql)?|mysql|redis|amqp)://[^:\s/@]+:)[^@\s]+@")
SENSITIVE_KEYS = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|authorization|auth|cookie|session|"
                            r"private[_-]?key|credential|signature|otp|pin)$")


def scrub_text(text: str) -> str:
    text = secret_broker.redact(text)
    text = _DSN.sub(lambda m: m.group(1) + "[SECRET]@", text)
    text = _KV_SECRET.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + "[SECRET]", text)
    for pat in SECRETS:
        text = pat.sub("[SECRET]", text)
    text = EMAIL.sub("[EMAIL]", text)
    return PHONE.sub("[PHONE]", text)


def scrub(value: Any, _depth: int = 0) -> Any:
    if _depth > 20:
        return "[TRUNCATED]"
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, Mapping):
        return {str(k): ("[REDACTED]" if SENSITIVE_KEYS.search(str(k)) else scrub(v, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [scrub(v, _depth + 1) for v in value]
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) >= 10**9:
        return "[PHONE]"  # a 10+ digit integer is treated as a possible phone number
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return scrub_text(repr(value))


def is_clean(value: Any) -> bool:
    return scrub(value) == (value if not isinstance(value, (tuple, set, frozenset)) else list(value))


def safe_alert(sink: Any, event: Mapping[str, Any]) -> Mapping[str, Any]:
    clean = scrub(dict(event))
    sink.emit(clean)
    return clean
