"""Merge order with the fixes placed where they are needed."""
from __future__ import annotations

import heapq
from dataclasses import dataclass
from typing import Collection, Sequence

from .fixes import anchor_gitignore, network_clients, root_requirements, sample_values
from .guard_pins import guard_pins
from .inventory import undeclared_overlaps
from .model import PullRequest, ShiftError
from .samples import SAMPLES

# before -> after, where the imports alone do not force it. The leak gate comes first so that it sees every later PR.
REQUIRED_ORDER = ((8, 16), (15, 16), (7, 14), (7, 15), (7, 16), (7, 18), (7, 26), (16, 24), (16, 23), (20, 23), (22, 23), (23, 25))
FIXES = {
    "root-requirements": root_requirements, "anchor-gitignore": anchor_gitignore,
    "network-client": network_clients, "sample-values": sample_values, "guard-pins": guard_pins,
}
# Fixes that go into the same step as the merge, so main is never left failing in between.
WITH_MERGE = {
    8: ("anchor-gitignore",), 11: ("root-requirements",), 14: ("sample-values",), 15: ("sample-values",),
    16: ("network-client", "sample-values"), 17: ("network-client",), 18: ("sample-values",),
    23: ("guard-pins",), 25: ("guard-pins",), 26: ("sample-values",), 31: ("guard-pins",),
}


@dataclass(frozen=True)
class Step:
    pr: int
    branch: str
    head_sha: str
    fixes: tuple[str, ...]
    updates: tuple[int, ...] = ()  # on a conflict in a shared file, take this PR's version


def plan(prs: Sequence[PullRequest], merged: Collection[int] = ()) -> tuple[Step, ...]:
    """Dependencies first, then the lowest number. The same inventory always gives the same plan."""
    shared = undeclared_overlaps(prs)
    if shared:
        path, numbers = next(iter(shared.items()))
        raise ShiftError(f"{path} is changed by {' and '.join(f'#{n}' for n in numbers)}")
    by_number = {pr.number: pr for pr in prs}
    needs = {n: (set(pr.depends_on) | set(pr.updates)) - set(merged) for n, pr in by_number.items()}
    for before, after in REQUIRED_ORDER:
        if after in needs and before not in merged:
            needs[after].add(before)
    for number, wanted in sorted(needs.items()):
        if wanted - set(by_number):
            raise ShiftError(f"PR #{number} needs PR #{min(wanted - set(by_number))}, which is neither open nor merged")
    ready = [n for n, wanted in needs.items() if not wanted]
    heapq.heapify(ready)
    order: list[int] = []
    while ready:
        current = heapq.heappop(ready)
        order.append(current)
        for number, wanted in needs.items():
            if current in wanted:
                wanted.remove(current)
                if not wanted:
                    heapq.heappush(ready, number)
    if len(order) != len(by_number):
        raise ShiftError("circular dependency: " + ", ".join(f"#{n}" for n in sorted(set(by_number) - set(order))))
    return tuple(Step(n, by_number[n].branch, by_number[n].head_sha, WITH_MERGE.get(n, ()),
                      by_number[n].updates) for n in order)


def flagged_samples(prs: Sequence[PullRequest]) -> list[str]:
    """path:line of each made-up value that PR #7's gate will refuse, for the PRs in the plan."""
    open_numbers = {pr.number for pr in prs}
    return [f"#{pr} {path}:{line}" for pr, path, line in
            sorted({(s.pr, s.path, s.line) for s in SAMPLES if s.pr in open_numbers})]


def render(steps: Sequence[Step]) -> str:
    return "".join(f"{i}. merge #{s.pr} {s.branch} @ {s.head_sha[:12]}"
                   + (f" (newer files of {', '.join(f'#{n}' for n in s.updates)}: take this version)" if s.updates else "")
                   + (f" + fix {', '.join(s.fixes)}" if s.fixes else "") + "\n" for i, s in enumerate(steps, 1))
