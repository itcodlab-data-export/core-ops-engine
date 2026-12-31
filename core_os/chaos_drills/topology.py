"""Simulated multi-region topology: nodes, links, partitions and crashes (no network).

Nodes are plain names. Every pair is linked unless a partition cuts it or a node is
down. A node that is not listed in any partition group stays reachable from all.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations

REGIONS = ("region-a", "region-b")
WITNESSES = ("w-a", "w-b", "w-c")       # one per region plus a tie-breaker
LEDGER = "ledger"                       # the fenced delivery ledger (simulated provider side)


@dataclass
class Network:
    cut: set[frozenset[str]] = field(default_factory=set)
    down: set[str] = field(default_factory=set)

    def partition(self, *groups: set[str] | frozenset[str] | tuple[str, ...]) -> None:
        """Cut every link between members of different groups (adds to existing cuts)."""
        sets = [set(g) for g in groups]
        for g1, g2 in combinations(sets, 2):
            for a in g1:
                for b in g2:
                    if a != b:
                        self.cut.add(frozenset((a, b)))

    def isolate(self, node: str, others: set[str]) -> None:
        for o in others:
            if o != node:
                self.cut.add(frozenset((node, o)))

    def heal(self) -> None:
        self.cut.clear()

    def crash(self, node: str) -> None:
        self.down.add(node)

    def restore(self, node: str) -> None:
        self.down.discard(node)

    def reachable(self, a: str, b: str) -> bool:
        if a in self.down or b in self.down:
            return False
        return a == b or frozenset((a, b)) not in self.cut
