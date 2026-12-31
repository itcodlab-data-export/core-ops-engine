"""Copy pipeline in a fixed 3-stage order, with the L6 render guard always last.

  1. clean every scraped field: stray `{` / `}` removed, whitespace collapsed
  2. fill the template's `{field}` slots and append the plain-text opt-out footer
     (sender, company, postal address, reply-to-opt-out line)
  3. render guard (L6): blocks blank / None / N/A / unresolved `{}`; subject 2-4 words with no
     emoji, no "!" and no fake "Re:" / "Fwd:"; body 40-85 words; first email has 0 links,
     0 images and 0 HTML (so no tracking pixel)

Any guard finding raises RenderBlocked: nothing half-rendered is ever returned.
"""
from __future__ import annotations

import re
import string
from dataclasses import dataclass
from typing import Mapping

from ..errors import CoreOSError

SUBJECT_WORDS = (2, 4)
BODY_WORDS = (40, 85)
_BLANK_TOKENS = re.compile(r"(?i)(?<![\w-])(none|null|undefined|nan|n/?a|tbd|xxx)(?![\w-])")
_LINK = re.compile(r"(?i)https?://|www\.|\]\(|\b[a-z0-9-]+\.(?:com|net|org|io|co|in|ly|me)/")
_HTML = re.compile(r"<\s*/?\s*[a-zA-Z][^>]*>")
_EMOJI = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]")
_FAKE_THREAD = re.compile(r"(?i)^\s*(re|fwd?|fw)\s*:")
_SPACES = re.compile(r"\s+")


class RenderBlocked(CoreOSError):
    def __init__(self, violations: list[str]) -> None:
        super().__init__("render guard blocked: " + ", ".join(violations))
        self.violations = list(violations)


@dataclass(frozen=True)
class Footer:
    sender_name: str
    company: str
    postal_address: str

    def text(self) -> str:
        for part in (self.sender_name, self.company, self.postal_address):
            if not isinstance(part, str) or not part.strip():
                raise RenderBlocked(["footer_incomplete"])
        return (f"{self.sender_name.strip()}, {self.company.strip()}, {self.postal_address.strip()}\n"
                "Not the right person, or not interested? Reply \"no thanks\" and I will not email you again.")


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    body: str           # body without footer
    footer: str

    @property
    def text(self) -> str:
        return f"{self.body}\n\n{self.footer}"


def clean_field(value: object) -> str:
    """Stage 1: scraped text can never carry template syntax into stage 2."""
    if value is None:
        return ""
    return _SPACES.sub(" ", str(value).replace("{", "").replace("}", "")).strip()


def _fill(template: str, fields: Mapping[str, str]) -> tuple[str, list[str]]:
    """Stage 2: fill known `{name}` slots; unknown slots stay as-is for the guard to catch.
    Also returns the slots whose (cleaned) value is empty."""
    out, empty = [], []
    try:
        parts = list(string.Formatter().parse(template))
    except ValueError:
        raise RenderBlocked(["template_malformed"]) from None
    for literal, name, spec, conv in parts:
        out.append(literal)
        if name is None:
            continue
        if name in fields and not spec and not conv:
            out.append(fields[name])
            if not fields[name]:
                empty.append(name)
        else:
            out.append("{" + name + "}")
    return "".join(out), empty


def word_count(text: str) -> int:
    return len([w for w in _SPACES.split(text.strip()) if w])


def guard_findings(subject: str, body: str, *, first_email: bool = True) -> list[str]:
    """Stage 3 (L6). Returns finding names; empty means the email may go out."""
    found = []
    for label, text in (("subject", subject), ("body", body)):
        if not text.strip():
            found.append(f"{label}_blank")
        if "{" in text or "}" in text:
            found.append(f"{label}_unresolved_placeholder")
        if _BLANK_TOKENS.search(text):
            found.append(f"{label}_blank_token")
    if not SUBJECT_WORDS[0] <= word_count(subject) <= SUBJECT_WORDS[1]:
        found.append("subject_word_count")
    if _EMOJI.search(subject):
        found.append("subject_emoji")
    if "!" in subject:
        found.append("subject_exclamation")
    if _FAKE_THREAD.search(subject) and first_email:
        found.append("subject_fake_reply")
    if not BODY_WORDS[0] <= word_count(body) <= BODY_WORDS[1]:
        found.append("body_word_count")
    if first_email:
        if _LINK.search(body):
            found.append("body_link")
        if _HTML.search(body):
            found.append("body_html_or_image")
    return found


def render_email(subject_tpl: str, body_tpl: str, scraped: Mapping[str, object], footer: Footer,
                 *, first_email: bool = True) -> RenderedEmail:
    fields = {k: clean_field(v) for k, v in scraped.items()}          # stage 1
    subject, empty_s = _fill(subject_tpl, fields)                       # stage 2
    body, empty_b = _fill(body_tpl, fields)
    subject, body = _SPACES.sub(" ", subject).strip(), body.strip()
    footer_text = footer.text()
    findings = [f"field_blank:{n}" for n in sorted(set(empty_s + empty_b))]
    findings += guard_findings(subject, body, first_email=first_email)  # stage 3, always last
    if findings:
        raise RenderBlocked(findings)
    return RenderedEmail(subject, body, footer_text)
