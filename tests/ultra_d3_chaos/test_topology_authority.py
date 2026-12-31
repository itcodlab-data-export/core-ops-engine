"""Quorum authority, network model and fenced ledger (offline, deterministic)."""
from core_os.chaos_drills.authority import FencedLedger, QuorumAuthority
from core_os.chaos_drills.topology import LEDGER, Network


def test_partition_cuts_only_cross_group_links():
    net = Network()
    net.partition({"region-a", "w-a"}, {"region-b", "w-b"})
    assert not net.reachable("region-a", "w-b") and not net.reachable("w-a", "region-b")
    assert net.reachable("region-a", "w-a") and net.reachable("region-b", "w-b")
    assert net.reachable("region-a", LEDGER) and net.reachable("region-b", "w-c")
    net.heal()
    assert net.reachable("region-a", "w-b")


def test_crashed_node_reaches_nothing_until_restored():
    net = Network()
    net.crash("w-b")
    assert not net.reachable("region-a", "w-b") and not net.reachable("w-b", "w-b")
    net.restore("w-b")
    assert net.reachable("region-a", "w-b")


def test_majority_needed_and_live_lease_blocks_second_holder():
    net = Network()
    auth = QuorumAuthority(net, lease_ms=1000)
    assert auth.acquire("region-a", 0) == 1
    assert auth.acquire("region-b", 500) is None             # a's lease is live everywhere
    assert auth.acquire("region-b", 1000) == 2               # lease ran out: higher epoch
    assert not auth.renew("region-a", 1, 1100)               # a lost its majority


def test_minority_side_can_never_elect():
    net = Network()
    net.partition({"region-a", "w-a"}, {"region-b", "w-b", "w-c"})
    auth = QuorumAuthority(net, lease_ms=1000)
    assert auth.acquire("region-a", 0) is None
    assert auth.acquire("region-b", 0) == 1


def test_renew_extends_only_matching_epoch():
    auth = QuorumAuthority(Network(), lease_ms=1000)
    ep = auth.acquire("region-a", 0)
    assert auth.renew("region-a", ep, 600)
    assert auth.acquire("region-b", 1200) is None            # renewed until 1600
    assert not auth.renew("region-a", ep + 1, 700)


def test_quorum_defect_allows_two_writers():
    net = Network()
    net.partition({"region-a", "w-a"}, {"region-b", "w-b", "w-c"})
    auth = QuorumAuthority(net, lease_ms=1000, quorum_disabled=True)
    assert auth.acquire("region-a", 0) == 1 and auth.acquire("region-b", 0) == 1


def test_ledger_refuses_stale_epoch_and_duplicates():
    led = FencedLedger(Network())
    assert led.deliver("region-b", "job-1", 2, 0) == "ACCEPTED"
    assert led.deliver("region-a", "job-2", 1, 10) == "STALE_EPOCH"
    assert led.deliver("region-b", "job-1", 2, 20) == "DUPLICATE"
    assert [d.job_id for d in led.accepted] == ["job-1"] and len(led.refused) == 2


def test_ledger_unreachable_is_not_a_delivery():
    net = Network()
    net.isolate("region-a", {LEDGER})
    led = FencedLedger(net)
    assert led.deliver("region-a", "job-1", 1, 0) == "UNREACHABLE"
    assert not led.accepted and not led.is_done("job-1")


def test_fencing_defect_accepts_stale_and_duplicate():
    led = FencedLedger(Network(), fencing_disabled=True)
    for ep in (2, 1, 1):
        assert led.deliver("region-a", "job-1", ep, 0) == "ACCEPTED"
    assert len(led.accepted) == 3
