"""Shared builders for the D3-WAVE-2 suite (simulated data only, RFC 2606 domains only)."""
from __future__ import annotations

from core_os.chaos_forensics.epoch_verifier import TraceEvent


def ev(seq, kind, worker="w1", job="job-001", tok=1, gen=1, ts=None, key=""):
    return TraceEvent(seq, kind, worker, job, tok, gen, 1_000 + seq * 10 if ts is None else ts, key)


def clean_trace():
    """One job: grant, two writes, one dispatch, release."""
    return [ev(1, "GRANT"), ev(2, "WRITE"), ev(3, "WRITE"), ev(4, "DISPATCH", key="job-001:dispatch"),
            ev(5, "RELEASE")]


def crash_regrant_trace():
    """w1 crashes after dispatch; reaper grants w2 a new token; w2 finishes without re-dispatch."""
    return [ev(1, "GRANT"), ev(2, "WRITE"), ev(3, "DISPATCH", key="job-001:dispatch"),
            TraceEvent(4, "CRASH", "w1", ts_ms=1_040), TraceEvent(5, "RESTART", "w1", ts_ms=1_050),
            ev(6, "GRANT", worker="w2", tok=2, gen=2), ev(7, "WRITE", worker="w2", tok=2, gen=2),
            ev(8, "RELEASE", worker="w2", tok=2, gen=2)]
