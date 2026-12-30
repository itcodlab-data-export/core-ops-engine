"""Accelerated 14-day (336 h) soak on a virtual clock (CORE-026).

Each virtual hour: reconcile UNKNOWNs -> EAC heartbeat -> Neon CU/storage + EAC quota/watermark
guards + circuit breaker -> claim a (throttled) batch -> authorize -> dispatch. A fixed fault
timeline is injected, so two runs with the same inputs give the same result. The run returns raw
counts; release_scorecard turns them into GO / NO_GO.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from ..telemetry import cu_budget_guard as cu, eac_quota_guard as eacq
from .sim_core import SimCore
from .wave_gate import HourSignal, WaveGate

HOURS, JOBS_PER_HOUR, BASE_CU, STORAGE_GB, BASE_REQUESTS = 336, 4, 30.0, 0.2, 2_000
COOLDOWN_H = {"http_429": 2, "http_401": 6}
CU_SPIKE = {"cu_75": 76.0, "cu_85": 86.0, "cu_95": 96.0, "cu_missing": None}
JOB_FAULTS = {"worker_crash_after_send", "worker_crash_before_send", "stale_worker", "toctou_opt_out",
              "duplicate_enqueue"}
DEFAULT_FAULTS: tuple[tuple[int, str], ...] = (       # gaps of >= 48 clean hours let waves promote
    (50, "worker_crash_after_send"), (52, "worker_crash_before_send"), (54, "stale_worker"),
    (56, "toctou_opt_out"), (58, "duplicate_enqueue"), (110, "cu_75"), (111, "cu_85"), (112, "cu_95"),
    (113, "cu_missing"), (115, "eac_stale_watermark"), (170, "http_429"), (180, "http_401"),
    (190, "eac_quota_exhausted"), (250, "worker_crash_after_send"), (260, "toctou_opt_out"),
    (270, "stale_worker"))


@dataclass
class HourLog:
    hour: int
    tier: str
    eac_verdict: str
    breaker_open: bool
    batch: int
    deliveries: int = 0
    background_ran: bool = False
    faults: tuple = ()


@dataclass
class SoakResult:
    hours: int
    logs: list
    fault_jobs: dict
    core: SimCore
    gate: WaveGate
    outcomes: Counter = field(default_factory=Counter)
    critical_hours: list = field(default_factory=list)


def invariants(core: SimCore) -> dict[str, int]:
    per_job = Counter(d.job_id for d in core.deliveries)
    return {
        "double_sends": sum(n - 1 for n in per_job.values() if n > 1),
        "suppressed_leaks": sum(1 for d in core.deliveries
                                if core.suppressed_at.get(d.contact_hmac, d.tick + 1) < d.tick),
        "unknown_leaks": len(core.unknown_since) + sum(1 for h in core.resolved_after_h if h > 1),
        "cu_fail_open": sum(1 for d in core.deliveries if d.context["tier"] == cu.TIER_3),
        "eac_fail_open": sum(1 for d in core.deliveries if d.context["eac"] != "ALLOW"),
        "breaker_fail_open": sum(1 for d in core.deliveries if d.context["breaker"]),
    }


def breaches(core: SimCore) -> int:
    """Invariant breaches so far. An UNKNOWN still inside its 1 h reconciliation SLA is not one."""
    return sum(invariants(core).values()) - len(core.unknown_since)


def run_soak(hours: int = HOURS, faults=DEFAULT_FAULTS, defects=frozenset()) -> SoakResult:
    core, gate, backlog = SimCore(frozenset(defects)), WaveGate(), deque()
    by_hour: dict[int, list[str]] = {}
    for h, kind in faults:
        by_hour.setdefault(h, []).append(kind)
    breaker = {h + i for h, k in faults if k in COOLDOWN_H for i in range(COOLDOWN_H[k])}
    res = SoakResult(hours, [], {}, core, gate)
    seq, last_bad = 0, 0
    for h in range(hours):
        core.now_ms = h * 3_600_000
        kinds = tuple(by_hour.get(h, ()))
        core.reconcile(h)
        if "eac_stale_watermark" not in kinds:
            core.heartbeat()
        used = CU_SPIKE.get(next((k for k in kinds if k in CU_SPIKE), ""), BASE_CU)
        budget = cu.evaluate(used, STORAGE_GB)
        reqs = 99_500 if "eac_quota_exhausted" in kinds else BASE_REQUESTS
        eac_state = eacq.evaluate(reqs, core.now_ms, core.eac.state.watermark_ms)
        log = HourLog(h, budget.tier, eac_state.verdict, h in breaker, 0, 0, budget.allow_background, kinds)
        for _ in range(JOBS_PER_HOUR):
            seq += 1
            backlog.append(core.make_job(seq))
        ignore_cu = "ignore_cu_guard" in core.defects
        cu_ok = ignore_cu or budget.allow_dispatch
        if cu_ok and eac_state.verdict == "ALLOW" and not log.breaker_open:
            log.batch = JOBS_PER_HOUR if ignore_cu else cu.throttled_batch(JOBS_PER_HOUR, budget)
        context = {"tier": budget.tier, "eac": eac_state.verdict, "breaker": log.breaker_open}
        job_faults = [k for k in kinds if k in JOB_FAULTS]
        before = len(core.deliveries)
        for i in range(min(log.batch, len(backlog))):
            job = backlog.popleft()
            kind = job_faults[i] if i < len(job_faults) else None
            outcome = _process(core, job, h, context, kind, backlog)
            res.outcomes[outcome] += 1
            if kind:
                res.fault_jobs[(h, kind)] = (job.job_id, outcome)
        log.deliveries = len(core.deliveries) - before
        res.logs.append(log)
        bad = breaches(core)
        unhealthy = bool(kinds) or log.tier != cu.NORMAL or log.eac_verdict != "ALLOW" or log.breaker_open
        gate.observe(h, HourSignal(len(kinds), len(core.unknown_since), unhealthy, critical=bad > last_bad))
        if bad > last_bad:
            res.critical_hours.append(h)
        last_bad = bad
    core.reconcile(hours)
    return res


def _process(core: SimCore, job, hour: int, context: dict, kind: str | None, backlog: deque) -> str:
    verdict, version = core.authorize(job)
    if verdict != "ALLOW":
        return verdict
    if kind == "stale_worker":
        newer = core.takeover(job)
        stale = core.dispatch(job, version, newer.fencing_token, hour, context)
        core.dispatch(newer, version, newer.fencing_token, hour, context)
        return stale
    crash = {"worker_crash_after_send": "after_send", "worker_crash_before_send": "before_send"}.get(kind)
    outcome = core.dispatch(job, version, job.fencing_token, hour, context,
                            race_opt_out=kind == "toctou_opt_out", crash=crash)
    if kind == "duplicate_enqueue" and outcome == "ACCEPTED":
        again = core.takeover(job)            # at-least-once queue hands the same job out again
        return core.dispatch(again, version, again.fencing_token, hour, context)
    if outcome == "HOLD":
        backlog.append(job)
    return outcome
