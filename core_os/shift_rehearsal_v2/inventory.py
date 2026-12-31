"""Check the list of open pull requests before anything is planned from it."""
from __future__ import annotations

import re
from typing import Any, Collection, Iterable, Mapping

from .model import PullRequest, ShiftError

REQUIRED = frozenset(range(4, 25))  # PR #4 to #24; newer ones are planned too when they are listed


def load(records: Iterable[Mapping[str, Any]], merged: Collection[int] = (),
         required: Collection[int] = REQUIRED) -> list[PullRequest]:
    """Every required PR must be listed or already merged. Anything unclear is an error, not a guess."""
    found: dict[int, PullRequest] = {}
    for record in records:
        try:
            number, branch, sha = record["number"], record["head"], record["sha"]
            base, paths = record["base"], tuple(record["paths"])
            needs, updates = tuple(record.get("depends_on", ())), tuple(record.get("updates", ()))
        except (KeyError, TypeError):
            raise ShiftError("a pull request record is incomplete") from None
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ShiftError("a pull request number is not a positive whole number")
        if number in found:
            raise ShiftError(f"PR #{number} is listed twice")
        if number in merged:
            raise ShiftError(f"PR #{number} is listed as both open and merged")
        if base != "main":
            raise ShiftError(f"PR #{number} does not target main")
        if not re.fullmatch(r"[0-9a-f]{40}", str(sha)):
            raise ShiftError(f"PR #{number} has no full commit SHA")
        if record.get("draft", False) is not False:
            raise ShiftError(f"PR #{number} is a draft")
        if not paths or not all(isinstance(p, str) and p and not p.startswith("/") and ".." not in p.split("/")
                                for p in paths):
            raise ShiftError(f"PR #{number} has a missing or unsafe file list")
        found[number] = PullRequest(number, str(branch), sha, tuple(sorted(set(paths))), needs, updates)
    if len({pr.branch for pr in found.values()}) != len(found):
        raise ShiftError("two pull requests use the same branch")
    missing = sorted(set(required) - set(found) - set(merged))
    if missing:
        raise ShiftError("not in the inventory: " + ", ".join(f"#{n}" for n in missing))
    return [found[n] for n in sorted(found)]


def overlaps(prs: Iterable[PullRequest]) -> dict[str, tuple[int, ...]]:
    """{path: PRs that touch it} for shared paths only. Letter case is ignored, as on Windows and macOS."""
    owners: dict[str, list[int]] = {}
    for pr in prs:
        for path in {p.lower() for p in pr.paths}:
            owners.setdefault(path, []).append(pr.number)
    return {path: tuple(sorted(n)) for path, n in sorted(owners.items()) if len(n) > 1}


def undeclared_overlaps(prs: Iterable[PullRequest]) -> dict[str, tuple[int, ...]]:
    """Shared paths that no declared update explains. The last PR on a path must update every other one."""
    listed = list(prs)
    updates = {pr.number: set(pr.updates) for pr in listed}
    return {path: numbers for path, numbers in overlaps(listed).items()
            if not any(set(numbers) - {n} <= updates[n] for n in numbers)}
