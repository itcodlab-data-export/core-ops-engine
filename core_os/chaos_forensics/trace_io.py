"""JSON-lines trace I/O for the epoch verifier (offline files only, no network)."""
from __future__ import annotations

import json
from dataclasses import asdict
from typing import Iterable

from core_os.chaos_forensics.epoch_verifier import TraceEvent, Verdict, Violation, verify_trace


def parse_trace(lines: Iterable[str]) -> tuple[list[TraceEvent], list[Violation]]:
    """JSON-lines -> events. Bad lines are returned as MALFORMED violations, never silently dropped."""
    events, problems = [], []
    for n, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            events.append(TraceEvent(**json.loads(line)))
        except (ValueError, TypeError) as exc:
            problems.append(Violation("MALFORMED", -n, f"line {n}: {type(exc).__name__}"))
    return events, problems


def to_jsonl(events: list[TraceEvent]) -> list[str]:
    return [json.dumps(asdict(e), sort_keys=True) for e in events]


def verify_lines(lines: Iterable[str]) -> Verdict:
    """Parse and verify; a malformed line alone is enough to force RECONCILIATION_REQUIRED."""
    events, problems = parse_trace(lines)
    return verify_trace(events, problems)
