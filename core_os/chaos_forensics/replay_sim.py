"""Seeded crash / restart simulator that emits lease traces for the epoch verifier.

The simulated lease manager is correct by construction: one global generation counter, one fencing
token counter per job, a durable dispatch ledger, and a reaper that re-grants a crashed worker's job.
`bug=` deliberately breaks one guarantee so the forensics can prove it catches the defect.
Pure Python and fully deterministic for a given seed: no clock, no network, no provider.
"""
from __future__ import annotations

import random
from dataclasses import asdict

from core_os.chaos_forensics.epoch_verifier import TraceEvent

BUGS = ("none", "zombie_write", "duplicate_dispatch", "split_brain", "token_reuse", "generation_reuse",
        "clock_regression", "trace_gap")


def simulate_crash_restart(seed: int, jobs: int = 6, workers: int = 3, crash_rate: float = 0.35,
                           writes_per_lease: int = 3, bug: str = "none") -> list[TraceEvent]:
    if bug not in BUGS:
        raise ValueError(f"unknown bug {bug!r}")
    rng = random.Random(seed)
    names = [f"w{n}" for n in range(1, workers + 1)]
    events: list[TraceEvent] = []
    state = {"seq": 0, "ts": 1_000, "gen": 0}
    tokens: dict[str, int] = {}
    ledger: set[str] = set()                         # durable record of dispatched keys
    injected = False

    def emit(kind: str, worker: str, job: str = "", tok: int = 0, gen: int = 0, key: str = "") -> None:
        state["seq"] += 1
        state["ts"] += rng.randint(1, 40)
        events.append(TraceEvent(state["seq"], kind, worker, job, tok, gen, state["ts"], key))

    for j in range(1, jobs + 1):
        job = f"job-{j:03d}"
        done = False
        attempts = 0
        while not done and attempts < 8:
            attempts += 1
            worker = rng.choice(names)
            state["gen"] += 1
            tokens[job] = tokens.get(job, 0) + 1
            tok, gen = tokens[job], state["gen"]
            emit("GRANT", worker, job, tok, gen)
            crash_at = rng.randint(0, writes_per_lease + 1) if rng.random() < crash_rate else None
            crashed = False
            for step in range(writes_per_lease + 2):      # last step = crash after dispatch, before release
                if crash_at is not None and step == crash_at and attempts < 7:
                    emit("CRASH", worker)
                    emit("RESTART", worker)
                    if bug == "zombie_write" and not injected:
                        emit("WRITE", worker, job, tok, gen)
                        injected = True
                    crashed = True
                    break
                if step < writes_per_lease:
                    emit("WRITE", worker, job, tok, gen)
                elif step == writes_per_lease:
                    key = f"{job}:dispatch"
                    if key not in ledger or (bug == "duplicate_dispatch" and not injected):
                        injected = injected or key in ledger
                        emit("DISPATCH", worker, job, tok, gen, key)
                        ledger.add(key)
            if crashed:
                continue
            emit("RELEASE", worker, job, tok, gen)
            done = True
    if bug in {"zombie_write", "duplicate_dispatch"} and not injected and events:
        last = next(e for e in reversed(events) if e.kind == "GRANT")
        state["gen"] += 1
        tokens[last.job_id] += 1
        emit("GRANT", last.worker, last.job_id, tokens[last.job_id], state["gen"])
        if bug == "zombie_write":
            emit("CRASH", last.worker)
            emit("RESTART", last.worker)
            emit("WRITE", last.worker, last.job_id, tokens[last.job_id], state["gen"])
        else:
            emit("DISPATCH", last.worker, last.job_id, tokens[last.job_id], state["gen"], f"{last.job_id}:dispatch")
    return _inject(events, bug, names, rng)


def _inject(events: list[TraceEvent], bug: str, names: list[str], rng: random.Random) -> list[TraceEvent]:
    """Post-hoc defects that a correct manager can never produce."""
    if bug in {"none", "zombie_write", "duplicate_dispatch"} or len(events) < 4:
        return events
    grants = [i for i, e in enumerate(events) if e.kind == "GRANT"]
    i = grants[len(grants) // 2] if grants else 1
    ev = events[i]
    if bug == "split_brain":
        other = next(n for n in names if n != ev.worker) if len(names) > 1 else ev.worker + "x"
        rogue = TraceEvent(ev.seq + 1, "WRITE", other, ev.job_id, ev.fencing_token, ev.generation, ev.ts_ms)
        return _renumber(events[: i + 1] + [rogue] + events[i + 1:])
    if bug == "token_reuse":
        same = [g for g in grants if events[g].job_id == ev.job_id and g != i]
        tok = events[same[0]].fencing_token if same else 0
        return _replace(events, i, fencing_token=tok if tok else ev.fencing_token - 1)
    if bug == "generation_reuse":
        return _replace(events, i, generation=max(0, ev.generation - 1))
    if bug == "clock_regression":
        return _replace(events, i, ts_ms=max(0, events[0].ts_ms - rng.randint(1, 5)))
    return events[:i] + events[i + 1:]                   # trace_gap: one event lost


def _replace(events: list[TraceEvent], i: int, **change) -> list[TraceEvent]:
    data = asdict(events[i])
    data.update(change)
    return events[:i] + [TraceEvent(**data)] + events[i + 1:]


def _renumber(events: list[TraceEvent]) -> list[TraceEvent]:
    return [TraceEvent(**{**asdict(e), "seq": n}) for n, e in enumerate(events, start=1)]
