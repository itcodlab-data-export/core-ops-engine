"""CO1: 10-minute time-sliced, cross-platform interleaved pacing.

Pacing and concurrency limits only. Hard ceiling per slice and at run time:
max 10 API/mail slots + 2 Browser slots.
"""
from __future__ import annotations

import random
import threading
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from typing import Sequence

from ..errors import CapacityExhausted
from ..mbc import Job

SLICE_SECONDS = 600
MAX_API_SLOTS = 10
MAX_BROWSER_SLOTS = 2


def slot_kind(job: Job) -> str:
    return "browser" if job.channel == "browser" else "api"


@dataclass
class Slice:
    index: int
    start_offset_s: int
    jobs: list[Job] = field(default_factory=list)

    def count(self, kind: str) -> int:
        return sum(1 for j in self.jobs if slot_kind(j) == kind)


def plan_slices(jobs: Sequence[Job], *, seed: int, max_api: int = MAX_API_SLOTS,
                max_browser: int = MAX_BROWSER_SLOTS) -> list[Slice]:
    """Shuffle inside each platform (seeded, deterministic), round-robin across
    platforms, then pack into 10-minute slices without exceeding either ceiling."""
    if max_api < 0 or max_browser < 0:
        raise ValueError("ceilings must be >= 0")
    rng = random.Random(seed)
    by_platform: "OrderedDict[str, list[Job]]" = OrderedDict()
    for job in sorted(jobs, key=lambda j: (j.platform, j.job_id)):
        by_platform.setdefault(job.platform, []).append(job)
    for bucket in by_platform.values():
        rng.shuffle(bucket)
    platforms = list(by_platform)
    rng.shuffle(platforms)
    interleaved: list[Job] = []
    while any(by_platform[p] for p in platforms):
        for p in platforms:
            if by_platform[p]:
                interleaved.append(by_platform[p].pop(0))

    slices: list[Slice] = []
    ceilings = {"api": max_api, "browser": max_browser}
    for job in interleaved:
        kind = slot_kind(job)
        if ceilings[kind] == 0:
            raise CapacityExhausted(f"no {kind} capacity configured")
        target = next((s for s in slices if s.count(kind) < ceilings[kind]), None)
        if target is None:
            target = Slice(index=len(slices), start_offset_s=len(slices) * SLICE_SECONDS)
            slices.append(target)
        target.jobs.append(job)
    return slices


class ConcurrencyGate:
    """Run-time hard ceiling. acquire() never blocks: a full gate raises."""

    def __init__(self, max_api: int = MAX_API_SLOTS, max_browser: int = MAX_BROWSER_SLOTS) -> None:
        self._limits = {"api": max_api, "browser": max_browser}
        self._used: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def acquire(self, kind: str) -> None:
        with self._lock:
            if kind not in self._limits:
                raise CapacityExhausted(f"unknown slot kind {kind!r}")
            if self._used[kind] >= self._limits[kind]:
                raise CapacityExhausted(f"{kind} slots full ({self._limits[kind]})")
            self._used[kind] += 1

    def release(self, kind: str) -> None:
        with self._lock:
            if self._used[kind] <= 0:
                raise RuntimeError(f"release without acquire for {kind}")
            self._used[kind] -= 1

    def in_use(self, kind: str) -> int:
        with self._lock:
            return self._used[kind]
