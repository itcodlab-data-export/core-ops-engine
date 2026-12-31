"""Bounded retry + DLQ wrappers for the engines that exist: the copy linter, the footer
builder and the pre-shift audit.

guarded_run(engine, item_id, payload, fn):
  OK           fn returned; value attached
  REFUSED      fn raised a decision error (copy blocked, stale fence, bad payload, ...): never
               retried, never quarantined; the error code is reported, not its text
  QUARANTINED  transient errors (timeout / connection) exhausted the retry policy, or an
               unexpected error happened; the item goes to the DLQ with a scrubbed payload
Every error report holds the error class name and a scrubbed, length-capped message only.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from ..spam_linter.copy_linter import lint
from ..spam_linter.footer_builder import FooterParts, build_footer
from ..spam_linter.violations import LintBlocked
from .quarantine import Quarantine
from .retry import NEVER_RETRY, RetryPolicy, retry_call
from .scrubber import scrub_text

OK, REFUSED, QUARANTINED = "OK", "REFUSED", "QUARANTINED"
ENGINES = ("copy_linter", "footer_builder", "pre_shift_audit")
MAX_ERROR_TEXT = 160


@dataclass(frozen=True)
class GateResult:
    engine: str
    item_id: str
    status: str
    value: Any = None
    error_code: str | None = None
    error_text: str | None = None
    attempts: int = 0


def redacted_error(exc: BaseException) -> tuple[str, str]:
    return type(exc).__name__, scrub_text(str(exc))[:MAX_ERROR_TEXT]


class GateRunner:
    def __init__(self, quarantine: Quarantine, policy: RetryPolicy, *, sleep: Callable[[float], None],
                 rng: random.Random) -> None:
        self.quarantine, self.policy, self._sleep, self._rng = quarantine, policy, sleep, rng

    def guarded_run(self, engine: str, item_id: str, payload: Mapping[str, Any], fn: Callable[[], Any]) -> GateResult:
        if engine not in ENGINES:
            raise ValueError("unknown engine")
        calls = {"n": 0}

        def counted() -> Any:
            calls["n"] += 1
            return fn()

        try:
            out = retry_call(counted, self.policy, sleep=self._sleep, rng=self._rng)
        except NEVER_RETRY as exc:
            code, text = redacted_error(exc)
            if isinstance(exc, LintBlocked):
                text = ",".join(exc.report.codes())
            return GateResult(engine, item_id, REFUSED, None, code, text, calls["n"])
        except Exception as exc:  # transient errors exhausted, or anything unexpected: quarantine
            code, text = redacted_error(exc)
            self.quarantine.put(item_id, f"{engine}:{code.lower()}", dict(payload))
            return GateResult(engine, item_id, QUARANTINED, None, code, text, calls["n"])
        return GateResult(engine, item_id, OK, out.value, None, None, out.attempts)

    def lint_copy(self, item_id: str, subject: str, body: str, footer: str | None, *,
                  first_email: bool = True) -> GateResult:
        def run() -> Any:
            report = lint(subject, body, footer, first_email=first_email)
            if not report.ok:
                raise LintBlocked(report)
            return report

        return self.guarded_run("copy_linter", item_id, {"subject": subject, "body": body}, run)

    def footer(self, item_id: str, parts: FooterParts) -> GateResult:
        return self.guarded_run("footer_builder", item_id, {"business": parts.business_name},
                                lambda: build_footer(parts))

    def audit(self, item_id: str, run_audit: Callable[[], Any]) -> GateResult:
        return self.guarded_run("pre_shift_audit", item_id, {}, run_audit)
