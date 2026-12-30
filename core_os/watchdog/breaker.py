"""GATEWAY_DEGRADED circuit breaker (CORE-018).

Trips (auto-pause) on any of:
  - PROBE_FAILURES: N consecutive heartbeats with a failed probe (sustained, not one blip)
  - ERROR_RATIO: share of failed requests in the rolling window >= threshold (min sample)
  - LATENCY_SPIKE: mean request latency in the window >= ratio x baseline (min sample)
On trip: state GATEWAY_DEGRADED, paused, on_pause callback, one zero-PII alert.
Resume is explicit and only after a fully healthy heartbeat.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

from .alerts import AlertEmitter
from .heartbeat import HeartbeatReport

HEALTHY = "HEALTHY"
GATEWAY_DEGRADED = "GATEWAY_DEGRADED"
REASONS = ("PROBE_FAILURES", "ERROR_RATIO", "LATENCY_SPIKE")


@dataclass(frozen=True)
class BreakerConfig:
    probe_failures_to_trip: int = 3
    window_size: int = 50
    min_sample: int = 20
    max_error_ratio: float = 0.5
    baseline_latency_ms: float = 500.0
    latency_spike_ratio: float = 2.0


class GatewayBreaker:
    def __init__(self, config: BreakerConfig | None = None, *, alerts: AlertEmitter | None = None,
                 on_pause: Callable[[str], None] | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.config = config or BreakerConfig()
        self.state = HEALTHY
        self.reason: str | None = None
        self._alerts = alerts
        self._on_pause = on_pause
        self._clock = clock
        self._probe_fail_streak = 0
        self._last_heartbeat_ok = False
        self._window: deque[tuple[bool, float]] = deque(maxlen=self.config.window_size)

    @property
    def paused(self) -> bool:
        return self.state == GATEWAY_DEGRADED

    def record_heartbeat(self, report: HeartbeatReport) -> str:
        self._last_heartbeat_ok = report.ok
        self._probe_fail_streak = 0 if report.ok else self._probe_fail_streak + 1
        if self._probe_fail_streak >= self.config.probe_failures_to_trip:
            self._trip("PROBE_FAILURES", failed_probes=list(report.failed))
        return self.state

    def record_request(self, ok: bool, latency_ms: float) -> str:
        self._window.append((bool(ok), float(latency_ms)))
        n = len(self._window)
        if n < self.config.min_sample:
            return self.state
        errors = sum(1 for good, _ in self._window if not good)
        if errors / n >= self.config.max_error_ratio:
            self._trip("ERROR_RATIO", error_ratio=round(errors / n, 3))
            return self.state
        mean = sum(lat for _, lat in self._window) / n
        if mean >= self.config.baseline_latency_ms * self.config.latency_spike_ratio:
            self._trip("LATENCY_SPIKE", latency_ratio=round(mean / self.config.baseline_latency_ms, 2))
        return self.state

    def resume(self) -> bool:
        """Leave GATEWAY_DEGRADED only after a fully healthy heartbeat."""
        if not self.paused:
            return True
        if not self._last_heartbeat_ok:
            return False
        self.state, self.reason = HEALTHY, None
        self._probe_fail_streak = 0
        self._window.clear()
        return True

    def _trip(self, reason: str, **metrics) -> None:
        if self.paused:
            return
        self.state, self.reason = GATEWAY_DEGRADED, reason
        if self._on_pause is not None:
            self._on_pause(reason)
        if self._alerts is not None:
            self._alerts.emit_degraded(reason, at=self._clock(), **metrics)
