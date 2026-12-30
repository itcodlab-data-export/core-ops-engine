"""Injectable health probes (CORE-018).

A probe is any object with `name` and `check() -> bool`. The two required
probes are GATEWAY_ALIVE and TAILSCALE_UP. A probe that raises counts as down.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, Protocol

GATEWAY_ALIVE = "GATEWAY_ALIVE"
TAILSCALE_UP = "TAILSCALE_UP"
REQUIRED_PROBES = (GATEWAY_ALIVE, TAILSCALE_UP)


class Probe(Protocol):
    name: str

    def check(self) -> bool: ...


@dataclass(frozen=True)
class ProbeResult:
    name: str
    ok: bool
    latency_ms: float
    error: str | None = None


class CallableProbe:
    """Adapter: wrap a zero-arg callable returning truthy when healthy."""

    def __init__(self, name: str, fn: Callable[[], bool]) -> None:
        self.name = name
        self._fn = fn

    def check(self) -> bool:
        return bool(self._fn())


def run_probe(probe: Probe, clock: Callable[[], float] = time.monotonic) -> ProbeResult:
    start = clock()
    try:
        ok = bool(probe.check())
        err = None
    except Exception as exc:  # noqa: BLE001 - a crashing probe is a failed probe
        ok, err = False, type(exc).__name__
    return ProbeResult(probe.name, ok, round((clock() - start) * 1000.0, 3), err)
