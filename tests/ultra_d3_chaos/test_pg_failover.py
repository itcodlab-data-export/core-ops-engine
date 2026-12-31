"""Region failover on real Postgres: mbc fencing + UPE + EAC behind partitionable region links."""
import threading

import pytest

from core_os import mbc, outbox, upe
from core_os.chaos_drills.pg_drill import EAC_NODE, RegionLink, run_failover_drill
from core_os.chaos_drills.topology import Network
from core_os.errors import EACUnavailable, StaleWorkerError
from core_os.quota_governor.governor import AdaptiveGovernor
from core_os.quota_governor.telemetry import Sample

from ..helpers import BRANCH_POLICY, TODAY, RecordingProvider, make_job


def drill(db, eac, provider, **kw):
    return run_failover_drill(db, eac, provider, branch_policy=BRANCH_POLICY, today=lambda: TODAY, **kw)


def test_failover_drill_passes_with_one_delivery(db, eac):
    make_job(db, 1)
    provider = RecordingProvider()
    rep = drill(db, eac, provider)
    assert rep.verdict == "PASS", rep.phases
    assert dict(rep.phases) == {
        "authorize@region-a": "ALLOW", "dispatch@region-a(partitioned)": "EAC_UNAVAILABLE",
        "failover-requeue": "QUEUED", "authorize@region-b": "ALLOW", "dispatch@region-b": "ACCEPTED",
        "replay-stale-permit@region-a": "StaleWorkerError", "stale-fenced-write@region-a": "StaleWorkerError"}
    assert len(provider.sent) == 1 and rep.deliveries == 1
    assert rep.tokens["region-b"] > rep.tokens["region-a"]


def test_eac_lock_carries_region_b_fence_after_failover(db, eac):
    make_job(db, 1)
    rep = drill(db, eac, RecordingProvider())
    assert rep.verdict == "PASS"
    assert eac.state.locks["p-1"]["fencing_token"] == rep.tokens["region-b"]   # never region-a's fence
    outbox.run_once(db, eac)                                                    # flush the unlock
    assert eac.state.locks == {}
    with db.session() as conn:
        row = conn.execute("SELECT state, fencing_token, lease_owner FROM mbc_jobs WHERE job_id = 'job-1'").fetchone()
    assert row["state"] == "ACCEPTED" and row["fencing_token"] == rep.tokens["region-b"]
    assert row["lease_owner"].startswith("region-b/")


def test_region_link_fails_closed_while_partitioned(eac):
    net = Network()
    link = RegionLink(eac, "region-a", net)
    net.partition({"region-a"}, {EAC_NODE})
    with pytest.raises(EACUnavailable):
        link.revalidate({"job_id": "j"})
    with pytest.raises(EACUnavailable):
        link.sync({"watermark_ms": 1, "suppression_version": 0})
    assert link.refused == 2 and eac.revalidate_calls == 0 and eac.sync_calls == 0
    net.heal()
    assert link.revalidate({"job_id": "j"})["verdict"] == "DENY"


def test_partitioned_region_never_reaches_provider_even_with_eac_answering_allow(db, eac):
    make_job(db, 1)
    net = Network()
    gate = upe.UPE(db, RegionLink(eac, "region-a", net), branch_policy=BRANCH_POLICY, today=lambda: TODAY)
    [job] = mbc.claim_batch(db, "region-a/w", 1, used_cu_hours=0)
    d = gate.authorize(job)
    net.partition({"region-a"}, {EAC_NODE})
    provider = RecordingProvider()
    assert gate.dispatch(job, d.permit, provider).reason == "EAC_UNAVAILABLE"
    assert provider.sent == []


def test_concurrent_regional_claims_never_share_a_job(db, eac):
    for n in range(1, 9):
        make_job(db, n, account=f"acct-{n}")
    got: dict[str, list[str]] = {}

    def claim(region):
        got[region] = [j.job_id for j in mbc.claim_batch(db, f"{region}/w", 8, used_cu_hours=0)]

    threads = [threading.Thread(target=claim, args=(r,)) for r in ("region-a", "region-b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    a, b = set(got["region-a"]), set(got["region-b"])
    assert not (a & b) and len(a | b) == 8


def test_split_brain_double_claim_after_lapse_delivers_once(db, eac):
    from ..helpers import expire_lease
    make_job(db, 1)
    provider = RecordingProvider()
    gates = {r: upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY) for r in ("a", "b")}
    [ja] = mbc.claim_batch(db, "region-a/w", 1, used_cu_hours=0)
    da = gates["a"].authorize(ja)
    expire_lease(db, "job-1")
    [jb] = mbc.claim_batch(db, "region-b/w", 1, used_cu_hours=0)
    db_ = gates["b"].authorize(jb)
    results = []
    for gate, job, dec in ((gates["b"], jb, db_), (gates["a"], ja, da)):
        try:
            results.append(gate.dispatch(job, dec.permit, provider).status)
        except StaleWorkerError as exc:              # the stale region must be refused
            results.append(type(exc).__name__)
    assert results == ["ACCEPTED", "StaleWorkerError"] and len(provider.sent) == 1


@pytest.mark.parametrize("used,claims", [(10.0, 8), (80.0, 4), (90.0, 0), (99.0, 0)])
def test_governor_decision_matches_real_claim_batch(db, eac, used, claims):
    for n in range(1, 9):
        make_job(db, n, account=f"acct-{n}")
    d = AdaptiveGovernor(8, adaptive=False).observe(Sample(0, 0, used, 0))
    got = mbc.claim_batch(db, "region-a/w", 8, used_cu_hours=used)
    assert d.claim_limit == claims == len(got)


def test_nan_telemetry_claims_nothing_on_real_queue(db, eac):
    make_job(db, 1)
    d = AdaptiveGovernor(8).observe(Sample(0, 0, float("nan"), 0))
    assert d.claim_limit == 0
    assert mbc.claim_batch(db, "region-a/w", 8, used_cu_hours=float("nan")) == []
