"""Multi-region failover / split-brain drill runner (deterministic per seed, no network).

Each tick every region (in seeded order) keeps or seeks writer authority, picks the
lowest job it believes is pending, and delivers it after a seeded 1-2 tick latency.
Invariants checked after the run:
  - zero double deliveries (a job accepted twice)
  - single writer: one region per epoch, accepted epochs never go backwards
  - zombie deliveries (writer's quorum lease already gone on the true clock) are counted;
    they are safe only because the ledger fences them, and must be 0 without clock skew
  - liveness: every job delivered once the scenario ends healed
"""
from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field

from .authority import Delivery, FencedLedger, QuorumAuthority
from .topology import REGIONS, Network

TICK_MS = 100


@dataclass
class Writer:
    region: str
    skew_ms: int = 0                      # local clock = true clock + skew
    epoch: int | None = None
    trusted_until_ms: int = 0             # on the local clock
    inflight: tuple[str, int, int] | None = None  # (job_id, epoch, due_tick)
    stepped_down: int = 0
    standby_until_tick: int = 0           # a warm standby waits before its first election


@dataclass
class DrillResult:
    name: str
    seed: int
    accepted: int
    duplicates: int
    single_writer_violations: int
    zombie_deliveries: int
    stale_refused: int
    duplicate_refused: int
    epochs: list[int]
    complete: bool
    expect_complete: bool
    failovers: int
    notes: list[str] = field(default_factory=list)
    timeline: list[Delivery] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        ok = (self.duplicates == 0 and self.single_writer_violations == 0
              and (self.complete or not self.expect_complete))
        return "PASS" if ok else "FAIL"


Step = Callable[[Network, dict[str, Writer]], None]


def run(name: str, steps: dict[int, Step], *, seed: int, jobs: int = 200, ticks: int = 520,
        lease_ms: int = 1000, guard_ms: int = 200, expect_complete: bool = True,
        quorum_disabled: bool = False, fencing_disabled: bool = False) -> DrillResult:
    rng = random.Random(seed)
    net = Network()
    auth = QuorumAuthority(net, lease_ms, quorum_disabled=quorum_disabled)
    ledger = FencedLedger(net, fencing_disabled=fencing_disabled)
    writers = {r: Writer(r, standby_until_tick=0 if i == 0 else 5) for i, r in enumerate(REGIONS)}
    job_ids = [f"job-{i:03d}" for i in range(jobs)]
    leased: list[tuple[int, int, int]] = []   # (epoch, start_ms, end_ms) on the true clock
    epochs_seen: list[int] = []
    for tick in range(ticks):
        now = tick * TICK_MS
        if tick in steps:
            steps[tick](net, writers)
        order = list(writers.values())
        rng.shuffle(order)
        for w in order:
            if w.region in net.down:
                w.epoch, w.inflight = None, None
                continue
            local = now + w.skew_ms
            if w.inflight and w.inflight[2] <= tick:
                job, ep, _ = w.inflight
                w.inflight = None
                if ledger.deliver(w.region, job, ep, now) == "STALE_EPOCH":
                    w.epoch, w.stepped_down = None, w.stepped_down + 1
            renew_due = w.epoch is not None and local >= w.trusted_until_ms - lease_ms + lease_ms // 2
            if renew_due and auth.renew(w.region, w.epoch, now):
                w.trusted_until_ms = local + lease_ms - guard_ms
                leased.append((w.epoch, now, now + lease_ms))
            if w.epoch is not None and local >= w.trusted_until_ms:
                w.epoch = None
            if w.epoch is None and tick >= w.standby_until_tick:
                ep = auth.acquire(w.region, now)
                if ep is not None:
                    w.epoch, w.trusted_until_ms = ep, local + lease_ms - guard_ms
                    leased.append((ep, now, now + lease_ms))
                    epochs_seen.append(ep)
            if w.epoch is not None and w.inflight is None:
                pending = [j for j in job_ids if not ledger.is_done(j)]
                if pending:
                    w.inflight = (pending[0], w.epoch, tick + rng.choice((1, 2)))
    return _score(name, seed, ledger, leased, epochs_seen, job_ids, expect_complete, writers)


def _score(name: str, seed: int, ledger: FencedLedger, leased: list[tuple[int, int, int]],
           epochs: list[int], job_ids: list[str], expect_complete: bool,
           writers: dict[str, Writer]) -> DrillResult:
    seen: dict[str, int] = {}
    regions_per_epoch: dict[int, set[str]] = {}
    violations, zombie, last_epoch = 0, 0, 0
    for d in ledger.accepted:
        seen[d.job_id] = seen.get(d.job_id, 0) + 1
        regions_per_epoch.setdefault(d.epoch, set()).add(d.region)
        if d.epoch < last_epoch:
            violations += 1
        last_epoch = max(last_epoch, d.epoch)
        if not any(e == d.epoch and s <= d.at_ms < t for e, s, t in leased):
            zombie += 1
    violations += sum(len(r) - 1 for r in regions_per_epoch.values())
    refused = [why for _, why in ledger.refused]
    return DrillResult(
        name=name, seed=seed, accepted=len(ledger.accepted), duplicates=sum(n - 1 for n in seen.values()),
        single_writer_violations=violations, zombie_deliveries=zombie,
        stale_refused=refused.count("STALE_EPOCH"), duplicate_refused=refused.count("DUPLICATE"),
        epochs=sorted(set(epochs)), complete=all(ledger.is_done(j) for j in job_ids),
        expect_complete=expect_complete, failovers=max(len(set(epochs)) - 1, 0),
        notes=[f"{r}: stepped down {w.stepped_down}x" for r, w in sorted(writers.items()) if w.stepped_down],
        timeline=list(ledger.accepted))
