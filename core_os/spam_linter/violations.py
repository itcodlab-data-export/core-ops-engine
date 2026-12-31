"""Structured violation codes for the copy linter. A report carries codes and field names only,
never the offending text, so it is safe to log or export."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..errors import CoreOSError


class Code(str, Enum):
    SUBJECT_BLANK = "SUBJECT_BLANK"
    SUBJECT_WORD_COUNT = "SUBJECT_WORD_COUNT"
    SUBJECT_EMOJI = "SUBJECT_EMOJI"
    SUBJECT_EXCLAMATION = "SUBJECT_EXCLAMATION"
    SUBJECT_FAKE_REPLY = "SUBJECT_FAKE_REPLY"
    SUBJECT_MULTILINE = "SUBJECT_MULTILINE"
    SUBJECT_ALL_CAPS = "SUBJECT_ALL_CAPS"
    BODY_BLANK = "BODY_BLANK"
    BODY_WORD_COUNT = "BODY_WORD_COUNT"
    BODY_LINK = "BODY_LINK"
    BODY_IMAGE = "BODY_IMAGE"
    BODY_TRACKING_PIXEL = "BODY_TRACKING_PIXEL"
    BODY_HTML = "BODY_HTML"
    PLACEHOLDER_UNRESOLVED = "PLACEHOLDER_UNRESOLVED"
    BLANK_TOKEN = "BLANK_TOKEN"
    FIELD_BLANK = "FIELD_BLANK"
    FOOTER_MISSING = "FOOTER_MISSING"
    FOOTER_BLANK_TOKEN = "FOOTER_BLANK_TOKEN"
    FOOTER_LINK = "FOOTER_LINK"
    FOOTER_POSTAL_INVALID = "FOOTER_POSTAL_INVALID"
    FOOTER_PII = "FOOTER_PII"


@dataclass(frozen=True, order=True)
class Violation:
    code: Code
    field: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code.value, "field": self.field}


@dataclass(frozen=True)
class LintReport:
    violations: tuple[Violation, ...]

    @property
    def ok(self) -> bool:
        return not self.violations

    def codes(self) -> list[str]:
        return [v.code.value for v in self.violations]

    def as_dict(self) -> dict[str, object]:
        return {"ok": self.ok, "violations": [v.as_dict() for v in self.violations]}


class LintBlocked(CoreOSError):
    """The copy failed the linter: nothing may be sent. Carries the report, never the text."""

    def __init__(self, report: LintReport) -> None:
        super().__init__("copy blocked: " + ", ".join(report.codes()))
        self.report = report
