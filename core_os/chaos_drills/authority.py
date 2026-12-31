"""Quorum lease authority and fenced delivery ledger for the region drills (simulation).

- A region becomes the writer only with a majority of witness grants for a strictly
  higher epoch. A witness never grants while another holder's lease is live.
- A writer trusts its lease only until `lease_ms - guard_ms` on its own clock.
- The ledger is the last line of defence: it refuses any epoch lower than the highest
  it has accepted (fencing) and any second delivery of a job (idempotency).
Defects can be switched on to prove the drill catches a broken system.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .topology import LEDGER, WITNESSES, Network


@dataclass
class Witness:
    name: str
    promised_epoch: int = 0
    holder: str | None = None
    lease_until_ms: int = 0


@dataclass(frozen=True)
class Delivery:
    at_ms: int
    job_id: str
    epoch: int
    region: str


class QuorumAuthority:
    def __init__(self, network: Network, lease_ms: int, *, quorum_disabled: bool = False) -> None:
        self.network = network
        self.lease_ms = lease_ms
        self.quorum_disabled = quorum_disabled
        self.witnesses = {n: Witness(n) for n in WITNESSES}

    def _reachable(self, region: str) -> list[Witness]:
        return [w for w in self.witnesses.values() if self.network.reachable(region, w.name)]

    def _majority(self) -> int:
        return len(self.witnesses) // 2 + 1

    def acquire(self, region: str, now_ms: int) -> int | None:
        """New epoch for `region`, or None without a live majority (fail closed)."""
        reach = self._reachable(region)
        if self.quorum_disabled:  # DEFECT: self-election from whatever it can see
            epoch = max([w.promised_epoch for w in reach] + [0]) + 1
            for w in reach:
                w.promised_epoch, w.holder, w.lease_until_ms = epoch, region, now_ms + self.lease_ms
            return epoch
        free = [w for w in reach if w.holder in (None, region) or w.lease_until_ms <= now_ms]
        if len(free) < self._majority():
            return None
        epoch = max(w.promised_epoch for w in reach) + 1
        for w in free:
            w.promised_epoch, w.holder, w.lease_until_ms = epoch, region, now_ms + self.lease_ms
        return epoch

    def renew(self, region: str, epoch: int, now_ms: int) -> bool:
        """Extend the lease on a majority that still holds this exact epoch for us."""
        mine = [w for w in self._reachable(region)
                if w.holder == region and w.promised_epoch == epoch and w.lease_until_ms > now_ms]
        if len(mine) < self._majority() and not self.quorum_disabled:
            return False
        for w in mine:
            w.lease_until_ms = now_ms + self.lease_ms
        return bool(mine)


@dataclass
class FencedLedger:
    network: Network
    fencing_disabled: bool = False
    max_epoch: int = 0
    accepted: list[Delivery] = field(default_factory=list)
    refused: list[tuple[str, str]] = field(default_factory=list)
    _done: dict[str, Delivery] = field(default_factory=dict)

    def deliver(self, region: str, job_id: str, epoch: int, now_ms: int) -> str:
        if not self.network.reachable(region, LEDGER):
            return "UNREACHABLE"
        if not self.fencing_disabled:
            if epoch < self.max_epoch:
                self.refused.append((job_id, "STALE_EPOCH"))
                return "STALE_EPOCH"
            if job_id in self._done:
                self.refused.append((job_id, "DUPLICATE"))
                self.max_epoch = max(self.max_epoch, epoch)
                return "DUPLICATE"
        self.max_epoch = max(self.max_epoch, epoch)
        d = Delivery(now_ms, job_id, epoch, region)
        self.accepted.append(d)
        self._done.setdefault(job_id, d)
        return "ACCEPTED"

    def is_done(self, job_id: str) -> bool:
        return job_id in self._done
