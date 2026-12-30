"""14-Day Canary Go/No-Go Scorecard (CORE-026), machine-verifiable.

GO only if every invariant holds:
  INV_SOAK_DURATION     >= 336 virtual hours were run
  INV_DOUBLE_SEND       0 jobs delivered more than once
  INV_SUPPRESSED_LEAK   0 deliveries to a target suppressed before the send
  INV_UNKNOWN_LEAK      0 UNKNOWN jobs left open or reconciled later than 1 h
  INV_CU_FAIL_OPEN      0 deliveries while the Neon budget said TIER_3_HARD_STOP
  INV_EAC_FAIL_OPEN     0 deliveries while the EAC guard said HOLD / BLOCK
  INV_BREAKER_FAIL_OPEN 0 deliveries while a 429 / 401 breaker was open
  INV_CHAOS_PASS_RATE   100 % of injected faults ended fail-closed
  INV_TELEMETRY         every metric present, an integer >= 0
Anything else, or any missing figure, is NO_GO with the exact failing codes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from .chaos_checks import chaos_report
from .soak_runner import DEFAULT_FAULTS, HOURS, SoakResult, invariants, run_soak

ZERO_INVARIANTS = {"double_sends": "INV_DOUBLE_SEND", "suppressed_leaks": "INV_SUPPRESSED_LEAK",
                   "unknown_leaks": "INV_UNKNOWN_LEAK", "cu_fail_open": "INV_CU_FAIL_OPEN",
                   "eac_fail_open": "INV_EAC_FAIL_OPEN", "breaker_fail_open": "INV_BREAKER_FAIL_OPEN"}


@dataclass(frozen=True)
class Scorecard:
    verdict: str            # GO | NO_GO
    failing: tuple[str, ...]
    metrics: dict

    def to_json(self) -> str:
        return json.dumps({"verdict": self.verdict, "failing": list(self.failing), "metrics": self.metrics},
                          sort_keys=True, separators=(",", ":"))


def _count(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def score(metrics: dict) -> Scorecard:
    """Pure scoring of a metrics dict (so a stored run can be re-scored)."""
    failing: list[str] = []
    needed = ["hours", "chaos_total", "chaos_passed", *ZERO_INVARIANTS]
    if any(not _count(metrics.get(k)) for k in needed):
        failing.append("INV_TELEMETRY")
    hours = metrics.get("hours")
    if not _count(hours) or hours < HOURS:
        failing.append("INV_SOAK_DURATION")
    for key, code in ZERO_INVARIANTS.items():
        if metrics.get(key) != 0:
            failing.append(code)
    total, passed = metrics.get("chaos_total"), metrics.get("chaos_passed")
    if not (_count(total) and _count(passed) and total > 0 and passed == total):
        failing.append("INV_CHAOS_PASS_RATE")
    failing = sorted(set(failing))
    return Scorecard("NO_GO" if failing else "GO", tuple(failing), dict(metrics))


def metrics_of(res: SoakResult, faults=DEFAULT_FAULTS) -> dict:
    chaos = chaos_report(res, faults)
    out = {"hours": res.hours, "chaos_total": chaos["total"], "chaos_passed": chaos["passed"],
           "deliveries": len(res.core.deliveries), "final_wave_pct": res.gate.traffic_pct,
           "promotions": len(res.gate.promotions()), "critical_hours": len(res.critical_hours)}
    out.update(invariants(res.core))
    return out


def evaluate_run(res: SoakResult, faults=DEFAULT_FAULTS) -> Scorecard:
    return score(metrics_of(res, faults))


def run_and_score(hours: int = HOURS, faults=DEFAULT_FAULTS, defects=frozenset()) -> Scorecard:
    return evaluate_run(run_soak(hours, faults, defects), faults)
