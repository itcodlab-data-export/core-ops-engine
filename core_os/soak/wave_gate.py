"""Deterministic canary wave state machine (CORE-026).

WAVE_1_2 -> WAVE_2_5 -> WAVE_3_15 -> WAVE_4_50 (percent of traffic; values pinned in
safety_guard.WAVES). Promotion needs a continuous clean window of canary_window_hours (48 h):
zero incidents, zero unresolved UNKNOWN jobs, zero open circuit breakers. A non-critical hour
resets the window. A critical incident (an invariant breach) freezes the gate and rolls back
one wave; only an explicit operator unfreeze lifts it, and the window then starts from zero.
Missing telemetry counts as a dirty hour (fail closed). Hours must strictly increase.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..safety_guard import CEILINGS, WAVES

WAVE_NAMES = tuple(f"WAVE_{i}_{pct}" for i, pct in enumerate(WAVES, start=1))


@dataclass(frozen=True)
class HourSignal:
    incidents: int | None = 0
    unresolved_unknown: int | None = 0
    breaker_open: bool | None = False
    critical: bool = False

    def clean(self) -> bool:
        return self.incidents == 0 and self.unresolved_unknown == 0 and self.breaker_open is False


@dataclass
class WaveGate:
    window_h: int = CEILINGS["canary_window_hours"]
    index: int = 0
    clean_hours: int = 0
    frozen: bool = False
    last_hour: int | None = None
    events: list[tuple[int, str]] = field(default_factory=list)

    @property
    def wave(self) -> str:
        return WAVE_NAMES[self.index]

    @property
    def traffic_pct(self) -> int:
        return 0 if self.frozen else WAVES[self.index]

    def observe(self, hour: int, signal: HourSignal) -> str:
        if not isinstance(hour, int) or (self.last_hour is not None and hour <= self.last_hour):
            raise ValueError("hours must be strictly increasing integers")
        self.last_hour = hour
        if signal.critical:
            rolled = self.index > 0
            self.index = max(0, self.index - 1)
            self.frozen, self.clean_hours = True, 0
            return self._log(hour, "FROZEN_ROLLBACK" if rolled else "FROZEN")
        if self.frozen:
            return self._log(hour, "HELD_FROZEN")
        if not signal.clean():
            self.clean_hours = 0
            return self._log(hour, "WINDOW_RESET")
        self.clean_hours += 1
        if self.clean_hours >= self.window_h and self.index < len(WAVES) - 1:
            self.index += 1
            self.clean_hours = 0
            return self._log(hour, f"PROMOTED_{self.wave}")
        return self._log(hour, "CLEAN")

    def unfreeze(self, hour: int) -> str:
        """Operator action after the incident is understood. The 48 h window restarts."""
        self.frozen, self.clean_hours = False, 0
        return self._log(hour, "UNFROZEN")

    def promotions(self) -> list[tuple[int, str]]:
        return [(h, e) for h, e in self.events if e.startswith("PROMOTED_")]

    def _log(self, hour: int, event: str) -> str:
        self.events.append((hour, event))
        return event
