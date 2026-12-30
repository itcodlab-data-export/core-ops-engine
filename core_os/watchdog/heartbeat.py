"""5-minute heartbeat evaluator (CORE-018)."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, Sequence

from .probes import REQUIRED_PROBES, Probe, ProbeResult, run_probe

HEARTBEAT_INTERVAL_S = 300.0


@dataclass(frozen=True)
class HeartbeatReport:
    at: float
    results: tuple[ProbeResult, ...]

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.results)

    @property
    def failed(self) -> tuple[str, ...]:
        return tuple(r.name for r in self.results if not r.ok)

    @property
    def max_latency_ms(self) -> float:
        return max((r.latency_ms for r in self.results), default=0.0)


class HeartbeatEvaluator:
    def __init__(self, probes: Sequence[Probe], *, interval_s: float = HEARTBEAT_INTERVAL_S,
                 clock: Callable[[], float] = time.monotonic) -> None:
        names = [p.name for p in probes]
        missing = [n for n in REQUIRED_PROBES if n not in names]
        if missing:
            raise ValueError(f"required probes missing: {missing}")
        if len(set(names)) != len(names):
            raise ValueError("probe names must be unique")
        if interval_s <= 0:
            raise ValueError("interval must be positive")
        self._probes = tuple(probes)
        self.interval_s = float(interval_s)
        self._clock = clock
        self._last_at: float | None = None

    def due(self) -> bool:
        return self._last_at is None or self._clock() - self._last_at >= self.interval_s

    def evaluate(self) -> HeartbeatReport:
        now = self._clock()
        self._last_at = now
        return HeartbeatReport(now, tuple(run_probe(p, self._clock) for p in self._probes))

    def tick(self) -> HeartbeatReport | None:
        """Run the probes only when the interval has passed; else None."""
        return self.evaluate() if self.due() else None
