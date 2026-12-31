"""Real-Postgres region failover drill over the execution core (mbc fencing + UPE + EAC).

Two regional workers share one Neon queue and one EAC. A region link wraps the EAC
client and fails closed (EACUnavailable) while that region is partitioned from it.
Phases: authorize in region-a -> partition region-a -> region-a dispatch HOLDs ->
failover (fenced re-queue, region-b claims) -> region-b delivers -> heal -> region-a's
stale permit and stale writes are refused. The provider is passed in by the caller.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .. import mbc, upe
from ..db import Database
from ..eac import EACClient
from ..errors import EACUnavailable, StaleWorkerError
from .topology import Network

EAC_NODE = "eac"


class RegionLink:
    """EACClient for one region; fails closed while the region cannot reach the EAC."""

    def __init__(self, inner: EACClient, region: str, network: Network) -> None:
        self._inner, self.region, self._net = inner, region, network
        self.refused = 0

    def _check(self) -> None:
        if not self._net.reachable(self.region, EAC_NODE):
            self.refused += 1
            raise EACUnavailable(f"{self.region} partitioned from EAC")

    def sync(self, payload: Mapping[str, Any]) -> None:
        self._check()
        self._inner.sync(payload)

    def revalidate(self, req: Mapping[str, Any]) -> dict[str, str]:
        self._check()
        return self._inner.revalidate(req)


@dataclass
class PgDrillReport:
    phases: list[tuple[str, str]] = field(default_factory=list)
    stale_refusals: int = 0
    deliveries: int = 0
    tokens: dict[str, int] = field(default_factory=dict)

    def note(self, phase: str, outcome: str) -> None:
        self.phases.append((phase, outcome))

    @property
    def verdict(self) -> str:
        return "PASS" if self.deliveries == 1 and self.stale_refusals >= 2 else "FAIL"


def _idempotency_rows(db: Database, job_id: str) -> int:
    with db.session() as conn:
        return int(conn.execute("SELECT count(*) AS n FROM idempotency_keys WHERE job_id = %s",
                                (job_id,)).fetchone()["n"])


def run_failover_drill(db: Database, eac: EACClient, provider: upe.Provider, *,
                       branch_policy: Mapping[str, set[str]], today: Callable,
                       used_cu_hours: float = 0.0) -> PgDrillReport:
    net = Network()
    link_a, link_b = RegionLink(eac, "region-a", net), RegionLink(eac, "region-b", net)
    gate_a = upe.UPE(db, link_a, branch_policy=branch_policy, today=today)
    gate_b = upe.UPE(db, link_b, branch_policy=branch_policy, today=today)
    rep = PgDrillReport()

    [a] = mbc.claim_batch(db, "region-a/worker-1", 1, used_cu_hours=used_cu_hours)
    rep.tokens["region-a"] = a.fencing_token
    decision_a = gate_a.authorize(a)
    rep.note("authorize@region-a", decision_a.verdict)

    net.partition({"region-a"}, {"region-b", EAC_NODE})
    held = gate_a.dispatch(a, decision_a.permit, provider) if decision_a.permit else None
    rep.note("dispatch@region-a(partitioned)", held.reason if held else "NO_PERMIT")

    requeued = upe.retry(db, a.job_id)                      # fenced re-queue of the HELD job
    rep.note("failover-requeue", "QUEUED" if requeued else "NOOP")
    [b] = mbc.claim_batch(db, "region-b/worker-1", 1, used_cu_hours=used_cu_hours)
    rep.tokens["region-b"] = b.fencing_token
    decision_b = gate_b.authorize(b)
    rep.note("authorize@region-b", decision_b.verdict)
    if decision_b.permit is not None:
        rep.note("dispatch@region-b", gate_b.dispatch(b, decision_b.permit, provider).status)

    net.heal()
    for phase, attempt in (("replay-stale-permit@region-a",
                            lambda: gate_a.dispatch(a, decision_a.permit, provider)),
                           ("stale-fenced-write@region-a", lambda: _stale_write(db, a))):
        try:
            attempt()
            rep.note(phase, "ACCEPTED_BY_MISTAKE")
        except StaleWorkerError:
            rep.stale_refusals += 1
            rep.note(phase, "StaleWorkerError")
    rep.deliveries = _idempotency_rows(db, a.job_id)
    return rep


def _stale_write(db: Database, job: mbc.Job) -> None:
    with db.session() as conn:
        mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "DISPATCHING",
                             ("AUTHORIZED", "ACCEPTED", "CLAIMED"), require_live_lease=False)
