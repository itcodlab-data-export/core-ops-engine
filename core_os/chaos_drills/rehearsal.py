"""One-call D3-ULTRA rehearsal over the offline drills (no database): GO only if every
region drill PASSes on every seed, every injected defect is caught, and every quota
simulation PASSes. The Postgres drills (pg_drill, migration_guard) run in the test suite."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..quota_governor import simulator
from . import scenarios

DEFECT_TARGETS = {"quorum_disabled": ("symmetric_split_brain", "split_brain_clock_skew", "flapping_partition"),
                  "fencing_disabled": ("split_brain_clock_skew",)}


@dataclass
class Rehearsal:
    drills: dict[str, str] = field(default_factory=dict)
    defects_caught: dict[str, bool] = field(default_factory=dict)
    quota: dict[str, str] = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        ok = (all(v == "PASS" for v in self.drills.values()) and all(self.defects_caught.values())
              and all(v == "PASS" for v in self.quota.values()))
        return "GO" if ok else "NO_GO"


def run(seeds: tuple[int, ...] = (1, 2, 3, 4, 5)) -> Rehearsal:
    out = Rehearsal()
    for r in scenarios.run_all(seeds):
        out.drills[f"{r.name}/seed{r.seed}"] = r.verdict
    for defect, names in DEFECT_TARGETS.items():
        for name in names:
            caught = all(scenarios.run_scenario(name, s, **scenarios.DEFECTS[defect]).verdict == "FAIL"
                         for s in seeds)
            out.defects_caught[f"{defect}@{name}"] = caught
    for name, report in simulator.run_all().items():
        out.quota[name] = report.verdict
    return out
