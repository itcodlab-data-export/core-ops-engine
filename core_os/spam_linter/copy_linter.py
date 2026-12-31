"""Copy linter and render guard for one-to-one email (structured violation codes).

Subject: 2-4 words, one line, no emoji, no "!", no ALL-CAPS shouting (a 4+ letter word in
capitals, or two capitalised words), no fake "Re:" / "Fwd:" on a first email.
Body: 40-85 words. First email: no links, no images, no HTML, no tracking pixel.
Render guard (subject, body, footer and every merge field): blank, None / null / N/A /
undefined tokens and unresolved {placeholders} are blocked.
The footer is required and is linted separately (it may hold the postal address, never a link).
There is deliberately no spam-trigger word list: copy is judged on structure and honesty, not on
dodging filters.
"""
from __future__ import annotations

import re
from typing import Mapping

from .violations import Code, LintBlocked, LintReport, Violation

SUBJECT_WORDS = (2, 4)
BODY_WORDS = (40, 85)
_SPACE = re.compile(r"\s+")
# Leaked empty values inside text: case-sensitive forms, so the English word "none" is fine.
_BLANK_TOKEN = re.compile(r"(?<![\w-])(None(?! of\b)|null|NULL|undefined|NaN|nan|N/A|n/a|TBD|XXX|\[\s*\]|"
                          r"<\s*blank\s*>)(?![\w-])")
_BLANK_VALUES = frozenset({"none", "null", "undefined", "nan", "n/a", "na", "tbd", "xxx", "-", "--", "?", "[]", "{}"})
_PLACEHOLDER = re.compile(r"\{[^{}]*\}|\{\{|\}\}|\[\[[^\]]*\]\]|%\([a-z_]+\)s|\$\{[^}]*\}|[{}]")
_EMOJI = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D]")
_FAKE_REPLY = re.compile(r"(?i)^\s*(re|fwd?|fw|aw|tr)\s*(\[\d+\])?\s*:")
_URL = re.compile(r"(?i)\b(?:https?|ftp)://|\bwww\.|\bmailto:|\]\(|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|"
                  r"io|co|in|uk|us|ly|me|app|dev|link|click|xyz)(?:/|\b)")
_IMG = re.compile(r"(?is)<\s*img\b[^>]*>")
_PIXEL_HINT = re.compile(r"(?i)(width\s*=\s*['\"]?[0-2]['\"\s/>]|height\s*=\s*['\"]?[0-2]['\"\s/>]|1x1|pixel|"
                         r"/open\b|/o\.gif|track|beacon|display\s*:\s*none)")
_HTML = re.compile(r"(?s)<\s*/?\s*[a-zA-Z][a-zA-Z0-9]*\b[^>]*>|&[a-z]+;|&#\d+;")
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_CAPS_WORD = re.compile(r"\b[A-Z]{2,}\b")


def shouting(subject: str) -> bool:
    caps = _CAPS_WORD.findall(subject)
    return any(len(w) >= 4 for w in caps) or len(caps) >= 2


def word_count(text: str) -> int:
    return len([w for w in _SPACE.split(text.strip()) if w])


def _guard(field: str, text: str) -> list[Violation]:
    out = []
    if not text or not text.strip():
        return [Violation(Code.FIELD_BLANK if field.startswith("field:") else
                          Code.SUBJECT_BLANK if field == "subject" else Code.BODY_BLANK, field)]
    if _PLACEHOLDER.search(text):
        out.append(Violation(Code.PLACEHOLDER_UNRESOLVED, field))
    if _BLANK_TOKEN.search(text) or (field.startswith("field:") and text.strip().lower() in _BLANK_VALUES):
        out.append(Violation(Code.BLANK_TOKEN, field))
    return out


def render_guard(fields: Mapping[str, object]) -> list[Violation]:
    """Every merge field must be a real, non-blank value before it touches a template."""
    out: list[Violation] = []
    for name in sorted(fields):
        value = fields[name]
        out += _guard(f"field:{name}", "" if value is None else str(value))
    return out


def lint_subject(subject: str, *, first_email: bool) -> list[Violation]:
    out = _guard("subject", subject or "")
    if any(v.code is Code.SUBJECT_BLANK for v in out):
        return out
    if "\n" in subject or "\r" in subject:
        out.append(Violation(Code.SUBJECT_MULTILINE, "subject"))
    if not SUBJECT_WORDS[0] <= word_count(subject) <= SUBJECT_WORDS[1]:
        out.append(Violation(Code.SUBJECT_WORD_COUNT, "subject"))
    if _EMOJI.search(subject):
        out.append(Violation(Code.SUBJECT_EMOJI, "subject"))
    if shouting(subject):
        out.append(Violation(Code.SUBJECT_ALL_CAPS, "subject"))
    if "!" in subject or "\u00a1" in subject:
        out.append(Violation(Code.SUBJECT_EXCLAMATION, "subject"))
    if first_email and _FAKE_REPLY.search(subject):
        out.append(Violation(Code.SUBJECT_FAKE_REPLY, "subject"))
    return out


def lint_body(body: str, *, first_email: bool) -> list[Violation]:
    out = _guard("body", body or "")
    if any(v.code is Code.BODY_BLANK for v in out):
        return out
    if not BODY_WORDS[0] <= word_count(body) <= BODY_WORDS[1]:
        out.append(Violation(Code.BODY_WORD_COUNT, "body"))
    if first_email:
        imgs = _IMG.findall(body)
        if any(_PIXEL_HINT.search(tag) for tag in imgs):
            out.append(Violation(Code.BODY_TRACKING_PIXEL, "body"))
        if imgs or _MD_IMAGE.search(body):
            out.append(Violation(Code.BODY_IMAGE, "body"))
        without_tags = _IMG.sub(" ", body)
        if _URL.search(without_tags) or any(_URL.search(t) for t in imgs):
            out.append(Violation(Code.BODY_LINK, "body"))
        if _HTML.search(body):
            out.append(Violation(Code.BODY_HTML, "body"))
    return out


def lint_footer(footer: str | None) -> list[Violation]:
    if footer is None or not footer.strip():
        return [Violation(Code.FOOTER_MISSING, "footer")]
    out = []
    if _BLANK_TOKEN.search(footer) or _PLACEHOLDER.search(footer):
        out.append(Violation(Code.FOOTER_BLANK_TOKEN, "footer"))
    if _URL.search(footer) or _IMG.search(footer):
        out.append(Violation(Code.FOOTER_LINK, "footer"))
    return out


def lint(subject: str, body: str, footer: str | None, *, first_email: bool = True,
         fields: Mapping[str, object] | None = None) -> LintReport:
    found = render_guard(fields or {})
    found += lint_subject(subject, first_email=first_email)
    found += lint_body(body, first_email=first_email)
    found += lint_footer(footer)
    return LintReport(tuple(sorted(set(found))))


def require_clean(subject: str, body: str, footer: str | None, **kw: object) -> LintReport:
    report = lint(subject, body, footer, **kw)  # type: ignore[arg-type]
    if not report.ok:
        raise LintBlocked(report)
    return report
