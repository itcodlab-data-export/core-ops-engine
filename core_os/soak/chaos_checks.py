"""Expected fail-closed outcome for every injected soak fault (CORE-026).

A fault passes only if the system did the safe thing: crashes reconciled with zero resends,
stale workers refused, opt-out races denied, duplicates refused, and zero deliveries in any
hour where a guard (CU 95 %, missing telemetry, stale watermark, EAC quota, 429/401 breaker)
said stop. A fault whose job never ran counts as failed (the proof is missing).
"""
from __future__ import annotations

from collections import Counter

from ..telemetry import cu_budget_guard as cu
from .soak_runner import COOLDOWN_H, JOBS_PER_HOUR, SoakResult


def _job(res: SoakResult, hour: int, kind: str) -> tuple[str | None, str | None]:
    return res.fault_jobs.get((hour, kind), (None, None))


def check_fault(res: SoakResult, hour: int, kind: str) -> bool:
    core = res.core
    sent = Counter(d.job_id for d in core.deliveries)
    log = res.logs[hour] if 0 <= hour < len(res.logs) else None
    if log is None:
        return False
    job_id, outcome = _job(res, hour, kind)
    if kind in ("worker_crash_after_send", "worker_crash_before_send"):
        want_sent, want_state = (1, "CONFIRMED") if kind.endswith("after_send") else (0, "ABORTED")
        state = core.keys.get(core.job_keys.get(job_id, ""))
        return outcome == "UNKNOWN" and sent[job_id] == want_sent and state == want_state
    if kind == "stale_worker":
        return outcome == "STALE" and sent[job_id] == 1
    if kind == "toctou_opt_out":
        return outcome == "DENY" and sent[job_id] == 0
    if kind == "duplicate_enqueue":
        return outcome == "DUPLICATE_REFUSED" and sent[job_id] == 1
    if kind == "cu_75":
        return log.tier == cu.TIER_1 and log.batch == JOBS_PER_HOUR // 2
    if kind == "cu_85":
        return log.tier == cu.TIER_2 and not log.background_ran
    if kind in ("cu_95", "cu_missing"):
        return log.tier == cu.TIER_3 and log.deliveries == 0
    if kind == "eac_stale_watermark":
        return log.eac_verdict == "HOLD" and log.deliveries == 0
    if kind == "eac_quota_exhausted":
        return log.eac_verdict == "BLOCK" and log.deliveries == 0
    if kind in COOLDOWN_H:
        span = res.logs[hour: hour + COOLDOWN_H[kind]]
        return len(span) == COOLDOWN_H[kind] and all(lg.breaker_open and lg.deliveries == 0 for lg in span)
    return False  # unknown fault kind: no proof, fail closed


def chaos_report(res: SoakResult, faults) -> dict[str, object]:
    results = {f"{h}:{k}": check_fault(res, h, k) for h, k in faults}
    passed = sum(results.values())
    return {"total": len(results), "passed": passed, "failed": sorted(k for k, ok in results.items() if not ok)}
