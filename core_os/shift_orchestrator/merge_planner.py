"""Deterministic merge order for open pull requests, plus the .gitignore patch.

python -m core_os.shift_orchestrator.merge_planner PLAN.json [.gitignore]
PLAN.json: {"merged": [n], "branches": [{"pr": n, "name": "...", "paths": ["..."], "depends_on": [n]}]}
Exit 0 = ready plan, 1 = the input cannot be planned safely.
"""
from __future__ import annotations

import difflib
import heapq
import json
import sys
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path
from typing import Iterable, Sequence

from ..errors import CoreOSError

REQUIRED_ORDER = ((8, 16),)  # the DR storage job needs the backup package
IGNORE_TRAP, IGNORE_FIX = "backups/", "/backups/"
IGNORE_AFTER = 8  # the pull request whose folders the trap hides


class PlanError(CoreOSError):
    """No safe order exists, or the input is incomplete."""


@dataclass(frozen=True)
class Branch:
    pr: int
    name: str
    paths: tuple[str, ...]
    depends_on: tuple[int, ...] = ()


@dataclass(frozen=True)
class Overlap:
    first: int  # merges first
    second: int  # must be refreshed from main before its own merge
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Plan:
    order: tuple[int, ...]
    overlaps: tuple[Overlap, ...]

    @property
    def needs_refresh(self) -> tuple[int, ...]:
        later = {o.second for o in self.overlaps}
        return tuple(pr for pr in self.order if pr in later)


def shared_paths(a: Iterable[str], b: Iterable[str]) -> tuple[str, ...]:
    """Same file, a file against a folder of the same name, or names that differ only in letter case."""
    left, right = {p.lower(): p for p in a}, {p.lower(): p for p in b}

    def clash(mine: dict[str, str], other: dict[str, str]) -> set[str]:
        folders = {"/".join(p.split("/")[:n]) for p in other for n in range(1, p.count("/") + 1)}
        return {mine[p] for p in mine if p in other or p in folders}
    return tuple(sorted(clash(left, right) | {p for p in clash(right, left) if p.lower() not in left}))


def _edges(branches: dict[int, Branch], merged: set[int]) -> dict[int, set[int]]:
    needs = {pr: set(b.depends_on) for pr, b in branches.items()}
    for before, after in REQUIRED_ORDER:
        if after in needs:
            needs[after].add(before)
    for pr, wanted in needs.items():
        wanted -= merged
        missing = wanted - set(branches)
        if missing:
            raise PlanError(f"PR #{pr} needs PR #{min(missing)}, which is neither open nor merged")
    return needs


def plan(branches: Sequence[Branch], merged: Iterable[int] = ()) -> Plan:
    """Dependencies first; among PRs that are free to go, the lowest number first."""
    by_pr, done = {b.pr: b for b in branches}, set(merged)
    if len(by_pr) != len(branches) or len({b.name for b in branches}) != len(branches):
        raise PlanError("a pull request or branch is listed twice")
    if done & set(by_pr):
        raise PlanError(f"PR #{min(done & set(by_pr))} is listed as both open and merged")
    empty = [b.pr for b in branches if not b.paths]
    if empty:
        raise PlanError(f"PR #{min(empty)} has no file list, so overlaps cannot be ruled out")
    needs = _edges(by_pr, done)
    ready = [pr for pr, wanted in needs.items() if not wanted]
    heapq.heapify(ready)
    order: list[int] = []
    while ready:
        current = heapq.heappop(ready)
        order.append(current)
        for pr, wanted in needs.items():
            if current in wanted:
                wanted.remove(current)
                if not wanted:
                    heapq.heappush(ready, pr)
    if len(order) != len(by_pr):
        stuck = ", ".join(f"#{pr}" for pr in sorted(set(by_pr) - set(order)))
        raise PlanError(f"circular dependency among or below {stuck}")
    overlaps = [Overlap(a, b, shared) for a, b in combinations(order, 2)
                if (shared := shared_paths(by_pr[a].paths, by_pr[b].paths))]
    return Plan(tuple(order), tuple(overlaps))


def patch_gitignore(text: str) -> tuple[str, str]:
    """(patched text, unified diff). Only an exact `backups/` line changes; a second run changes nothing."""
    lines = text.splitlines(keepends=True)
    fixed = [line.replace(IGNORE_TRAP, IGNORE_FIX) if line.strip() == IGNORE_TRAP else line for line in lines]
    diff = difflib.unified_diff(lines, fixed, "a/.gitignore", "b/.gitignore")
    return "".join(fixed), "".join(diff)


def render(result: Plan, branches: Sequence[Branch], ignore_diff: str = "") -> str:
    names = {b.pr: b.name for b in branches}
    lines = []
    for pr in result.order:
        shared = sorted({f"#{o.first}" for o in result.overlaps if o.second == pr}, key=lambda s: int(s[1:]))
        lines.append(f"merge #{pr} {names[pr]}" + (f" (refresh from main first: shares files with {', '.join(shared)})"
                                                    if shared else ""))
        if pr == IGNORE_AFTER and ignore_diff:
            lines.append(f"patch .gitignore: {IGNORE_TRAP} -> {IGNORE_FIX}")
    if ignore_diff and IGNORE_AFTER not in names:
        lines.insert(0, f"patch .gitignore: {IGNORE_TRAP} -> {IGNORE_FIX}")
    return "".join(f"{n}. {line}\n" for n, line in enumerate(lines, 1))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        data = json.loads(Path(args[0]).read_text(encoding="utf-8"))
        branches = [Branch(int(b["pr"]), b["name"], tuple(b["paths"]), tuple(b.get("depends_on", ())))
                    for b in data["branches"]]
        diff = patch_gitignore(Path(args[1]).read_text(encoding="utf-8"))[1] if len(args) > 1 else ""
        print(render(plan(branches, data.get("merged", ())), branches, diff), end="")
    except (PlanError, OSError, IndexError, KeyError, TypeError, ValueError) as exc:
        print(f"merge_planner: {exc if isinstance(exc, PlanError) else type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
