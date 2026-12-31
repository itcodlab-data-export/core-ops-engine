"""Deterministic epoch-fencing / split-brain forensics over a lease trace.

Proves offline that fencing tokens and lease generations only go up, no epoch had two writers, a
crashed or restarted worker never used its old lease, and no dispatch key went out twice. Any doubt
(gap, malformed line, clock going back) fails closed to RECONCILIATION_REQUIRED.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Iterable

KINDS = frozenset({"GRANT", "WRITE", "DISPATCH", "RELEASE", "CRASH", "RESTART"})
CLEAN = "CLEAN"
RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"


@dataclass(frozen=True)
class TraceEvent:
    seq: int
    kind: str
    worker: str
    job_id: str = ""
    fencing_token: int = 0
    generation: int = 0
    ts_ms: int = 0
    dispatch_key: str = ""


@dataclass(frozen=True)
class Violation:
    code: str
    seq: int
    detail: str


@dataclass(frozen=True)
class Verdict:
    state: str
    violations: tuple[Violation, ...]
    stats: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.state == CLEAN

    def codes(self) -> set[str]:
        return {v.code for v in self.violations}

    def digest(self) -> str:
        body = json.dumps([[v.code, v.seq, v.detail] for v in self.violations], sort_keys=True)
        return hashlib.sha256(body.encode()).hexdigest()


def _malformed(ev: TraceEvent) -> str | None:
    nums, texts = (ev.seq, ev.fencing_token, ev.generation, ev.ts_ms), (ev.kind, ev.worker, ev.job_id, ev.dispatch_key)
    if any(type(v) is not int for v in nums) or any(type(v) is not str for v in texts):
        return "wrong field type"
    if ev.kind not in KINDS:
        return f"unknown kind {ev.kind!r}"
    if not ev.worker or min(nums) < 0:
        return "missing worker or negative field"
    if ev.kind in {"GRANT", "WRITE", "DISPATCH", "RELEASE"} and not ev.job_id:
        return "lease event without job_id"
    if ev.kind == "DISPATCH" and not ev.dispatch_key:
        return "dispatch without dispatch_key"
    return None


def verify_trace(events: Iterable[TraceEvent], pre: Iterable[Violation] = ()) -> Verdict:
    out: list[Violation] = list(pre)
    holder: dict[str, tuple[str, int, int]] = {}     # job -> (worker, token, generation)
    last_token: dict[str, int] = {}
    writers: dict[int, set[str]] = {}
    crashed: set[str] = set()
    dispatched: set[str] = set()
    last_seq = last_ts = max_gen = 0
    stats = dict.fromkeys(("events", "grants", "writes", "dispatches", "crashes", "restarts"), 0)

    def bad(code: str, ev: TraceEvent, detail: str) -> None:
        out.append(Violation(code, ev.seq, detail))

    for ev in events:
        stats["events"] += 1
        problem = _malformed(ev)
        if problem:
            bad("MALFORMED", ev, problem)
            continue
        if ev.seq != last_seq + 1:
            bad("TRACE_GAP", ev, f"expected seq {last_seq + 1}, got {ev.seq}")
        last_seq = max(last_seq, ev.seq)
        if ev.ts_ms < last_ts:
            bad("CLOCK_REGRESSION", ev, f"ts {ev.ts_ms} < {last_ts}")
        last_ts = max(last_ts, ev.ts_ms)

        if ev.kind in {"CRASH", "RESTART"}:
            stats["crashes" if ev.kind == "CRASH" else "restarts"] += 1
            (crashed.add if ev.kind == "CRASH" else crashed.discard)(ev.worker)
            for job, (w, tok, gen) in list(holder.items()):
                if w == ev.worker and ev.kind == "RESTART":   # must re-acquire: old lease revoked
                    holder[job] = ("", tok, gen)
        elif ev.kind == "GRANT":
            stats["grants"] += 1
            if ev.generation <= max_gen:
                bad("NON_MONOTONIC_GENERATION", ev, f"generation {ev.generation} <= {max_gen}")
            if ev.fencing_token <= last_token.get(ev.job_id, 0):
                bad("NON_MONOTONIC_TOKEN", ev, f"{ev.job_id} token {ev.fencing_token}")
            max_gen = max(max_gen, ev.generation)
            last_token[ev.job_id] = max(last_token.get(ev.job_id, 0), ev.fencing_token)
            holder[ev.job_id] = (ev.worker, ev.fencing_token, ev.generation)
        else:
            _check_lease_use(ev, holder, crashed, writers, dispatched, stats, bad)

    for gen, ws in sorted(writers.items()):
        if len(ws) > 1:
            out.append(Violation("DUAL_WRITER", -gen, f"epoch {gen} writers {sorted(ws)}"))
    if not stats["events"]:
        out.append(Violation("EMPTY_TRACE", 0, "no events: nothing proves the run was clean"))
    stats["epochs"] = len(writers)
    return Verdict(RECONCILIATION_REQUIRED if out else CLEAN, tuple(out), stats)


def _check_lease_use(ev, holder, crashed, writers, dispatched, stats, bad) -> None:
    if ev.worker in crashed:
        bad("WRITE_WHILE_CRASHED", ev, f"{ev.worker} acted while crashed")
    held = holder.get(ev.job_id)
    if ev.kind in {"WRITE", "DISPATCH"}:
        writers.setdefault(ev.generation, set()).add(ev.worker)
    if held is None:
        bad("UNLEASED_WRITE", ev, f"{ev.kind} on {ev.job_id} with no lease")
    elif ev.fencing_token != held[1] or ev.generation != held[2]:
        bad("STALE_WRITE", ev, f"{ev.kind} token {ev.fencing_token} gen {ev.generation} vs {held[1]}/{held[2]}")
    elif not held[0]:
        bad("REVOKED_LEASE_USE", ev, f"{ev.worker} used a released or revoked lease")
    elif ev.worker != held[0]:
        bad("FOREIGN_WRITE", ev, f"{ev.worker} used a lease it does not hold")
    if ev.kind == "RELEASE":
        if held is not None and held[0] == ev.worker and held[1] == ev.fencing_token:
            holder[ev.job_id] = ("", held[1], held[2])
        return
    stats["writes" if ev.kind == "WRITE" else "dispatches"] += 1
    if ev.kind == "DISPATCH":
        if ev.dispatch_key in dispatched:
            bad("DUPLICATE_DISPATCH", ev, f"key {ev.dispatch_key} dispatched twice")
        dispatched.add(ev.dispatch_key)
