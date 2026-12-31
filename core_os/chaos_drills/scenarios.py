"""Named multi-region drills. Tick = 100 ms; lease 1 s; every drill ends healed unless noted."""
from __future__ import annotations

from collections.abc import Callable

from .drill import DrillResult, Step, Writer, run
from .topology import LEDGER, WITNESSES, Network

SIDE_A = {"region-a", "w-a"}
SIDE_B = {"region-b", "w-b", "w-c"}


def _do(*fns: Callable[[Network, dict[str, Writer]], None]) -> Step:
    def step(net: Network, writers: dict[str, Writer]) -> None:
        for fn in fns:
            fn(net, writers)
    return step


def _split(net: Network, _: dict[str, Writer]) -> None:
    net.partition(SIDE_A, SIDE_B)            # ledger stays reachable from both sides


def _heal(net: Network, _: dict[str, Writer]) -> None:
    net.heal()


def _skew_a(ms: int) -> Step:
    def step(_: Network, writers: dict[str, Writer]) -> None:
        writers["region-a"].skew_ms = ms
    return step


SCENARIOS: dict[str, tuple[dict[int, Step], dict]] = {
    # primary region dies mid-run; standby takes over after the lease runs out
    "clean_failover": ({30: lambda n, w: n.crash("region-a"), 200: lambda n, w: n.restore("region-a")}, {}),
    # classic split brain: both sides alive, witnesses split 1 / 2
    "symmetric_split_brain": ({25: _split, 180: _heal}, {}),
    # split brain while region-a's clock runs 900 ms slow: it keeps writing on a dead lease
    "split_brain_clock_skew": ({20: _do(_skew_a(-900), _split), 200: _do(_heal, _skew_a(0))}, {}),
    # region-a can reach the ledger but no witness at all
    "asymmetric_partition": ({30: lambda n, w: n.isolate("region-a", set(WITNESSES) | {"region-b"}),
                              190: _heal}, {}),
    # the partition flaps every 0.6 s
    "flapping_partition": ({t: (_split if (t // 6) % 2 == 0 else _heal) for t in range(20, 200, 6)} | {200: _heal},
                           {}),
    # two of three witnesses down: nobody may write (fail closed), then restore
    "witness_quorum_loss": ({20: _do(lambda n, w: n.crash("w-b"), lambda n, w: n.crash("w-c")),
                             120: _do(lambda n, w: n.restore("w-b"), lambda n, w: n.restore("w-c"))}, {}),
    # ledger unreachable from region-a only: its deliveries wait, region-b's go through
    "ledger_partition": ({20: lambda n, w: n.isolate("region-a", {LEDGER}), 150: _heal}, {}),
    # total isolation that never heals: zero writers, zero deliveries, run stays incomplete
    "total_isolation": ({10: lambda n, w: [n.isolate(x, set(WITNESSES) | {"region-a", "region-b"})
                                           for x in ("region-a", "region-b")]},
                        {"expect_complete": False, "ticks": 120}),
}

DEFECTS = {"quorum_disabled": {"quorum_disabled": True}, "fencing_disabled": {"fencing_disabled": True}}


def run_scenario(name: str, seed: int, **overrides) -> DrillResult:
    steps, opts = SCENARIOS[name]
    return run(name, steps, seed=seed, **(opts | overrides))


def run_all(seeds: tuple[int, ...] = (1, 2, 3)) -> list[DrillResult]:
    return [run_scenario(n, s) for n in SCENARIOS for s in seeds]
