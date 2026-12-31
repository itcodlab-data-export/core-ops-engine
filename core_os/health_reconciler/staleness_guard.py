"""Is each pull request fit for the Master Shift? Missing information counts as a problem, never as a pass."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, Mapping

STALE_AFTER = timedelta(days=7)


@dataclass(frozen=True)
class PullRequest:
    number: int
    head_sha: str
    updated_at: datetime
    paths: tuple[str, ...]
    ci_result: str | None = None  # "success", "failure", "pending"; None = no run found
    ci_sha: str | None = None  # the commit that run tested
    draft: bool = False


def flags(pr: PullRequest, now: datetime, stale_after: timedelta = STALE_AFTER) -> list[str]:
    found = []
    age = now - pr.updated_at
    if age > stale_after:
        found.append("STALE")
    if age < -timedelta(minutes=5):
        found.append("BAD_TIMESTAMP")
    if pr.draft:
        found.append("DRAFT")
    if not any(p.startswith("docs/handoffs/") and p.endswith(".md") for p in pr.paths):
        found.append("HANDOFF_MISSING")
    if not any(p.startswith("tests/") or "/test" in p or "/e2e/" in p for p in pr.paths):
        found.append("TESTS_MISSING")
    if pr.ci_result is None:
        found.append("CI_NOT_RUN")
    elif pr.ci_sha != pr.head_sha:
        found.append("CI_FOR_OLD_COMMIT")
    elif pr.ci_result != "success":
        found.append("CI_NOT_GREEN")
    return found


def shift_report(prs: Iterable[PullRequest], now: datetime) -> Mapping[int, list[str]]:
    return {pr.number: flags(pr, now) for pr in sorted(prs, key=lambda p: p.number)}


def ready(report: Mapping[int, list[str]]) -> bool:
    """An empty report is not ready: it means nothing was checked."""
    return bool(report) and not any(report.values())
