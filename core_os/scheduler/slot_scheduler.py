"""Time-sliced, tenant-isolated, fair-share slot scheduler (MBC side).

- Lanes: at most 10 API slots and 2 Worker slots running at once (hard ceilings).
- Fair share: tenants are served round-robin, one job per tenant per round, and the starting
  tenant rotates between calls, so a busy tenant cannot crowd out a quiet one.
- Cooldowns: a job waits until its account's `next_eligible_at_utc`; one running job per
  account. Accounts are keyed by (tenant_id, account_id), so tenants never share a cooldown.
- Priority: P1 (score >= 85) goes first, but after `p1_burst` P1 picks in a row a waiting
  standard job of that tenant is taken, so standard work is never starved.
- Inside a class: oldest first, preferring a different channel than the tenant's last pick.
All times must be timezone-aware (UTC compared); a naive time is refused.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

API, WORKER = "API", "WORKER"
MAX_API_SLOTS, MAX_WORKER_SLOTS = 10, 2
P1_SCORE = 85
P1_BURST = 3


def _aware(t: datetime, what: str) -> datetime:
    if not isinstance(t, datetime) or t.tzinfo is None:
        raise ValueError(f"{what} must be a timezone-aware datetime")
    return t


@dataclass(frozen=True)
class SlotJob:
    job_id: str
    tenant_id: str
    account_id: str
    channel: str
    lane: str
    score: int
    enqueued_at: datetime

    @property
    def p1(self) -> bool:
        return self.score >= P1_SCORE


class SlotScheduler:
    def __init__(self, *, max_api: int = MAX_API_SLOTS, max_worker: int = MAX_WORKER_SLOTS,
                 p1_burst: int = P1_BURST) -> None:
        if not (0 <= max_api <= MAX_API_SLOTS and 0 <= max_worker <= MAX_WORKER_SLOTS):
            raise ValueError("lane caps must stay within 10 API + 2 Worker")
        if p1_burst < 1:
            raise ValueError("p1_burst must be at least 1")
        self.caps = {API: max_api, WORKER: max_worker}
        self.p1_burst = p1_burst
        self._waiting: dict[str, SlotJob] = {}
        self._active: dict[str, SlotJob] = {}
        self._next_eligible: dict[tuple[str, str], datetime] = {}
        self._p1_streak: dict[str, int] = {}
        self._last_channel: dict[str, str] = {}
        self._cursor = 0

    def submit(self, job: SlotJob) -> None:
        if job.lane not in self.caps:
            raise ValueError("lane must be API or WORKER")
        _aware(job.enqueued_at, "enqueued_at")
        if job.job_id in self._waiting or job.job_id in self._active:
            raise ValueError("duplicate job_id")
        if not (job.tenant_id and job.account_id and job.channel):
            raise ValueError("tenant_id, account_id and channel are required")
        self._waiting[job.job_id] = job

    def set_next_eligible(self, tenant_id: str, account_id: str, at_utc: datetime) -> None:
        self._next_eligible[(tenant_id, account_id)] = _aware(at_utc, "next_eligible_at_utc")

    def active(self, lane: str | None = None) -> list[SlotJob]:
        return [j for j in self._active.values() if lane is None or j.lane == lane]

    def waiting(self) -> list[SlotJob]:
        return sorted(self._waiting.values(), key=lambda j: (j.enqueued_at, j.job_id))

    def release(self, job_id: str, *, next_eligible_at_utc: datetime | None = None) -> None:
        job = self._active.pop(job_id)
        if next_eligible_at_utc is not None:
            self.set_next_eligible(job.tenant_id, job.account_id, next_eligible_at_utc)

    def _eligible(self, tenant: str, now: datetime, free: dict[str, int]) -> list[SlotJob]:
        busy = {(j.tenant_id, j.account_id) for j in self._active.values()}
        out = []
        for j in self.waiting():
            key = (j.tenant_id, j.account_id)
            if j.tenant_id != tenant or free[j.lane] <= 0 or key in busy:
                continue
            if self._next_eligible.get(key, now) > now:
                continue
            out.append(j)
        return out

    def _choose(self, tenant: str, jobs: list[SlotJob]) -> SlotJob:
        p1 = [j for j in jobs if j.p1]
        std = [j for j in jobs if not j.p1]
        if p1 and (not std or self._p1_streak.get(tenant, 0) < self.p1_burst):
            pool, self._p1_streak[tenant] = p1, self._p1_streak.get(tenant, 0) + 1
        else:
            pool, self._p1_streak[tenant] = std, 0
        last = self._last_channel.get(tenant)
        return next((j for j in pool if j.channel != last), pool[0])

    def pick(self, now: datetime) -> list[SlotJob]:
        """Fill every free slot for this slice. Returns the jobs started, in start order."""
        _aware(now, "now")
        free = {lane: cap - len(self.active(lane)) for lane, cap in self.caps.items()}
        tenants = sorted({j.tenant_id for j in self._waiting.values()})
        if not tenants:
            return []
        start = self._cursor % len(tenants)
        order = tenants[start:] + tenants[:start]
        picked: list[SlotJob] = []
        progress = True
        while progress and any(v > 0 for v in free.values()):
            progress = False
            for tenant in order:
                jobs = self._eligible(tenant, now, free)
                if not jobs:
                    continue
                job = self._choose(tenant, jobs)
                del self._waiting[job.job_id]
                self._active[job.job_id] = job
                self._last_channel[tenant] = job.channel
                free[job.lane] -= 1
                picked.append(job)
                progress = True
        self._cursor = start + 1
        return picked

    def submit_all(self, jobs: Iterable[SlotJob]) -> None:
        for j in jobs:
            self.submit(j)
