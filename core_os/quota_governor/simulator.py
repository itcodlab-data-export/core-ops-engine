"""Deterministic 75 / 85 / 95 % guard simulator: one billing month, hourly samples.

The simulated world: every claimed job costs CU-hours and EAC requests; demand per hour
is seeded. Each hour the governor reads a sample (possibly faulted), the world runs the
claims it allows, and the true usage moves on. Checked invariants:
  - zero claims in any hour whose decision is SOFT_STOP / HARD_STOP
  - every faulted sample -> HARD_STOP, and `recover_samples` HARD_STOP hours follow it
  - true CU use never reaches 100 % of the budget
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

from .governor import LEVELS, MONTH_HOURS, AdaptiveGovernor, Decision
from .telemetry import HOURS_PER_DAY, Sample

FAULTS = {
    "nan": lambda s: Sample(s.month, s.hour, math.nan, s.eac_used),
    "missing": lambda s: Sample(s.month, s.hour, None, s.eac_used),
    "negative": lambda s: Sample(s.month, s.hour, -1.0, s.eac_used),
    "inf_eac": lambda s: Sample(s.month, s.hour, s.cu_used, math.inf),
    "missing_eac": lambda s: Sample(s.month, s.hour, s.cu_used, None),
    "backwards": lambda s: Sample(s.month, max(s.hour - 5, 0), s.cu_used, s.eac_used),
    "cu_drop": lambda s: Sample(s.month, s.hour, max((s.cu_used or 0) - 3.0, 0.0), s.eac_used),
}


@dataclass
class SimConfig:
    seed: int
    batch_size: int = 20
    hours: int = MONTH_HOURS
    demand: tuple[int, int] = (5, 20)          # jobs wanting a claim each hour
    cu_per_claim: float = 0.01
    eac_per_claim: float = 4.0
    idle_cu_per_hour: float = 0.0               # inbound / reconciliation work; stops at HARD_STOP
    faults: dict[int, str] = field(default_factory=dict)
    adaptive: bool = True


@dataclass
class SimReport:
    claims: int = 0
    first_hour: dict[str, int] = field(default_factory=dict)   # first hour each level was seen
    hours_at: dict[str, int] = field(default_factory=lambda: {lvl: 0 for lvl in LEVELS})
    final_cu_ratio: float = 0.0
    peak_eac_ratio: float = 0.0
    claims_while_stopped: int = 0
    fault_holds: int = 0
    fault_misses: int = 0
    recovery_holds: int = 0
    reasons: dict[str, int] = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        ok = self.claims_while_stopped == 0 and self.fault_misses == 0 and self.final_cu_ratio < 1.0
        return "PASS" if ok else "FAIL"


def simulate(cfg: SimConfig) -> SimReport:
    rng = random.Random(cfg.seed)
    gov = AdaptiveGovernor(cfg.batch_size, adaptive=cfg.adaptive)
    rep = SimReport()
    cu = eac = 0.0
    for hour in range(cfg.hours):
        if hour % HOURS_PER_DAY == 0:
            eac = 0.0
        true = Sample(0, hour, round(cu, 6), round(eac, 3))
        fault = cfg.faults.get(hour)
        d: Decision = gov.observe(FAULTS[fault](true) if fault else true)
        if fault:
            if d.level == "HARD_STOP" and d.claim_limit == 0:
                rep.fault_holds += 1
            else:
                rep.fault_misses += 1
        elif d.reason == "RECOVERING":
            rep.recovery_holds += 1
        rep.reasons[d.reason] = rep.reasons.get(d.reason, 0) + 1
        rep.hours_at[d.level] += 1
        rep.first_hour.setdefault(d.level, hour)
        want = rng.randint(*cfg.demand)
        granted = min(want, d.claim_limit) if d.allow_new_claims else 0
        if d.level in ("SOFT_STOP", "HARD_STOP") and granted:
            rep.claims_while_stopped += granted
        rep.claims += granted
        cu += (cfg.idle_cu_per_hour if d.allow_inbound else 0.0) + granted * cfg.cu_per_claim * rng.uniform(0.8, 1.2)
        eac += granted * cfg.eac_per_claim
        rep.peak_eac_ratio = max(rep.peak_eac_ratio, eac / gov.eac_budget)
    rep.final_cu_ratio = round(cu / gov.cu_budget, 6)
    return rep


def threshold_crossings(cfg: SimConfig) -> dict[str, int]:
    """Guard-only run (no projection) that records the hour each 75/85/95 line is crossed."""
    report = simulate(SimConfig(**{**cfg.__dict__, "adaptive": False}))
    return {lvl: report.first_hour[lvl] for lvl in LEVELS[1:] if lvl in report.first_hour}


SCENARIOS: dict[str, SimConfig] = {
    "steady_light": SimConfig(seed=11),
    "heavy_month": SimConfig(seed=12, demand=(30, 60), batch_size=60, cu_per_claim=0.006),
    "eac_flood": SimConfig(seed=13, demand=(400, 600), batch_size=600, cu_per_claim=0.00002,
                           eac_per_claim=10.0),
    "telemetry_faults": SimConfig(seed=14, demand=(30, 60), batch_size=60, cu_per_claim=0.006,
                                  faults={40: "nan", 41: "missing", 120: "negative", 200: "inf_eac",
                                          201: "missing_eac", 300: "backwards", 450: "cu_drop"}),
    "idle_burn_to_hard_stop": SimConfig(seed=16, demand=(10, 30), batch_size=40, cu_per_claim=0.004,
                                        idle_cu_per_hour=0.11),
    "late_spike": SimConfig(seed=15, demand=(10, 30), batch_size=200, cu_per_claim=0.004,
                            idle_cu_per_hour=0.05),
}


def run_all() -> dict[str, SimReport]:
    return {name: simulate(cfg) for name, cfg in SCENARIOS.items()}

