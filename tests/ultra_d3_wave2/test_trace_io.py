"""Wave 1: JSON-lines trace replay."""
from __future__ import annotations

import pytest

from core_os.chaos_forensics.replay_sim import simulate_crash_restart
from core_os.chaos_forensics.trace_io import parse_trace, to_jsonl, verify_lines


@pytest.mark.parametrize("seed", range(6))
def test_jsonl_round_trip_preserves_events(seed):
    events = simulate_crash_restart(seed)
    parsed, problems = parse_trace(to_jsonl(events))
    assert parsed == events and problems == []
    assert verify_lines(to_jsonl(events)).ok


def test_blank_lines_are_ignored():
    lines = to_jsonl(simulate_crash_restart(1))
    assert verify_lines(["", *lines, "   "]).ok


@pytest.mark.parametrize("line", ["{not json", "[1, 2]", "42", '{"seq": 1}', '{"seq":1,"kind":"GRANT","worker":"w","x":1}',
                                  '{"seq":"1","kind":"GRANT","worker":"w","job_id":"j"}'],
                         ids=["bad-json", "list", "number", "missing-fields", "extra-field", "string-seq"])
def test_bad_line_forces_reconciliation(line):
    lines = to_jsonl(simulate_crash_restart(2))
    v = verify_lines([*lines, line])
    assert not v.ok and "MALFORMED" in v.codes()


def test_dropped_line_in_replay_is_a_gap():
    lines = to_jsonl(simulate_crash_restart(3))
    del lines[len(lines) // 2]
    assert "TRACE_GAP" in verify_lines(lines).codes()
