"""Plain-text opt-out footer (fixed wording, no links, no tracking pixels).

The footer names the sender, the business and its physical postal address, and says how to opt
out by replying. The wording is fixed: one opt-out line, never rotated, no links, no tracking
parameters. The build fails closed when any part is blank, None, N/A or a placeholder, when the
postal address does not look like one (at least 3 words and a number such as a street or PIN
code), or when any part leaks an email address, phone number, URL or secret-like token.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .copy_linter import lint_footer
from .violations import Code, LintBlocked, LintReport, Violation

OPT_OUT_LINE = 'Not the right person, or not interested? Reply "no thanks" and I will not email you again.'
_BAD_PART = re.compile(r"(?i)^(none|null|undefined|nan|n/?a|tbd|xxx|-+|\?+)$|[{}<>]|https?://|www\.")
_PII = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+\.[A-Za-z0-9.\-]+|\+\d[\d\s-]{7,}\d|(?<!\d)[6-9]\d{9}(?!\d)|"
                  r"\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\b(sk|ghp|gho|xox[abpr])[-_][A-Za-z0-9_\-]{8,}|\bAKIA[0-9A-Z]{8,}|"
                  r"(?i:bearer|token|password|secret)\s*[:=]")
MAX_PART = 160


@dataclass(frozen=True)
class FooterParts:
    sender_name: str
    business_name: str
    postal_address: str


def _check(field: str, value: object) -> list[Violation]:
    if not isinstance(value, str) or not value.strip():
        return [Violation(Code.FOOTER_MISSING, f"footer:{field}")]
    v = value.strip()
    if _PII.search(v):
        return [Violation(Code.FOOTER_PII, f"footer:{field}")]
    if len(v) > MAX_PART or "\n" in v or _BAD_PART.search(v):
        return [Violation(Code.FOOTER_BLANK_TOKEN, f"footer:{field}")]
    if field == "postal_address" and (len(re.findall(r"[\w'-]+", v)) < 3 or not re.search(r"\d", v)):
        return [Violation(Code.FOOTER_POSTAL_INVALID, f"footer:{field}")]
    return []


def build_footer(parts: FooterParts) -> str:
    found = []
    for field in ("sender_name", "business_name", "postal_address"):
        found += _check(field, getattr(parts, field))
    if found:
        raise LintBlocked(LintReport(tuple(sorted(found))))
    text = f"{parts.sender_name.strip()}, {parts.business_name.strip()}\n{parts.postal_address.strip()}\n{OPT_OUT_LINE}"
    post = lint_footer(text)
    if post:
        raise LintBlocked(LintReport(tuple(sorted(post))))
    return text
