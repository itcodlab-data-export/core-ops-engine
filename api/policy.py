"""Gate policy read straight from core_os.safety_guard, so the dashboard shows the enforced values."""
from __future__ import annotations

from core_os import safety_guard as guard

from .schemas import CooldownTier, Gate, GateLayer, GatePolicy, SafetyGuardStatus, WarmupTier

GATE_NAMES = {1: "pre-flight", 2: "mid-flight", 3: "post-flight", 4: "hash lock"}


class CoreGatePolicy:
    def policy(self) -> GatePolicy:
        error = guard.lock_error()
        try:
            hashes = guard.current_hashes()
        except OSError:
            error, hashes = "SAFETY_LOCK_UNREADABLE", {}
        gates = tuple(
            Gate(gate=number, name=name, layers=tuple(
                GateLayer(layer_id=x.layer_id, name=x.name, status=x.status)
                for x in guard.LAYERS.values() if x.gate == number))
            for number, name in GATE_NAMES.items())
        return GatePolicy(gates=gates, rate_limits=dict(guard.CEILINGS),
                          safety_guard=SafetyGuardStatus(status=error or "MATCH", sha256=hashes))

    def warmup_tiers(self) -> tuple[WarmupTier, ...]:
        return tuple(WarmupTier(below_age_days=d, max_sends_per_day=n) for d, n in guard.WARMUP_RAMP)

    def cooldown_tiers(self) -> tuple[CooldownTier, ...]:
        c = guard.CEILINGS
        return (CooldownTier(strike=1, cooldown_hours=c["strike_1_hours"]),
                CooldownTier(strike=2, cooldown_hours=c["strike_2_hours"]),
                CooldownTier(strike=c["strikes_to_retire"], cooldown_hours=None))
