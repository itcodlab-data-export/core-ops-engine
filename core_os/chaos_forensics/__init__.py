"""D3-WAVE-2 chaos forensics: epoch fencing / split-brain trace analysis and a fault-injection matrix.

Offline and deterministic only: every trace is simulated, no network or provider call is made.
"""
from core_os.chaos_forensics.epoch_verifier import TraceEvent, Verdict, Violation, verify_trace
from core_os.chaos_forensics.fault_injector_matrix import (FAULTS, Decision, Scenario, decide,
                                                            run_matrix)
from core_os.chaos_forensics.replay_sim import simulate_crash_restart
from core_os.chaos_forensics.trace_io import parse_trace, to_jsonl, verify_lines

__all__ = ["TraceEvent", "Verdict", "Violation", "parse_trace", "verify_trace", "FAULTS", "Decision",
           "Scenario", "decide", "run_matrix", "simulate_crash_restart", "to_jsonl", "verify_lines"]
