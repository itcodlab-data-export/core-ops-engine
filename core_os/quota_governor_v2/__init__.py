"""D3-WAVE-2 adaptive quota governor: telemetry integrity guard and a simulated wave controller.

Fail closed: untrusted telemetry -> HARD_STOP, zero claims in SOFT_STOP or HARD_STOP.
"""
from core_os.quota_governor_v2.telemetry_integrity import GuardDecision, Snapshot, check, guard, seal
from core_os.quota_governor_v2.wave_controller import (AuditEntry, Observation, WaveController, simulate,
                                                       verify_audit)

__all__ = ["GuardDecision", "Snapshot", "check", "guard", "seal", "AuditEntry", "Observation",
           "WaveController", "simulate", "verify_audit"]
