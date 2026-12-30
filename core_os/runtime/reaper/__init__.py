"""Runtime reaper (CORE-016): two-stage 270 s / 300 s reaper and the fail-closed self-audit."""
from .process import OsProcessHandle, ProcessHandle
from .reaper import (EXITED, FLUSH_FAILED, HARD_DEADLINE_S, HARD_KILL, MAX_HARD_DEADLINE_S, ORPHAN_KILLED,
                     SOFT_DEADLINE_S, SOFT_FLUSH, ReapEvent, TwoStageReaper)
from .self_audit import BLOCK, PASS, AuditFailedError, AuditReport, require_pass, run_self_audit

__all__ = [
    "BLOCK", "EXITED", "FLUSH_FAILED", "HARD_DEADLINE_S", "HARD_KILL", "MAX_HARD_DEADLINE_S", "ORPHAN_KILLED",
    "PASS", "SOFT_DEADLINE_S", "SOFT_FLUSH", "AuditFailedError", "AuditReport", "OsProcessHandle",
    "ProcessHandle", "ReapEvent", "TwoStageReaper", "require_pass", "run_self_audit",
]
