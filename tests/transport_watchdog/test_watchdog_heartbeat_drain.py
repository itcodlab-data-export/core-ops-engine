"""CORE-018: 5-minute heartbeat over injectable probes and the in_flight == 0 drain lock."""
from __future__ import annotations

import threading

import pytest

from core_os.watchdog import (GATEWAY_ALIVE, HEARTBEAT_INTERVAL_S, TAILSCALE_UP, CallableProbe, DrainCoordinator,
                              DrainingError, DrainTimeoutError, HeartbeatEvaluator)

from .fakes import FakeClock, FlagProbe


def test_heartbeat_runs_every_five_minutes_only():
    clock = FakeClock()
    hb = HeartbeatEvaluator([FlagProbe(GATEWAY_ALIVE), FlagProbe(TAILSCALE_UP)], clock=clock)
    assert HEARTBEAT_INTERVAL_S == 300.0
    first = hb.tick()
    assert first is not None and first.ok and first.failed == ()
    clock.advance(299)
    assert hb.tick() is None
    clock.advance(1)
    assert hb.tick() is not None


def test_failed_or_crashing_probe_marks_heartbeat_unhealthy():
    hb = HeartbeatEvaluator([FlagProbe(GATEWAY_ALIVE, ok=False), FlagProbe(TAILSCALE_UP, boom=True)],
                            clock=FakeClock())
    report = hb.evaluate()
    assert not report.ok and report.failed == (GATEWAY_ALIVE, TAILSCALE_UP)
    assert report.results[1].error == "RuntimeError"


def test_heartbeat_requires_both_named_probes():
    with pytest.raises(ValueError):
        HeartbeatEvaluator([FlagProbe(GATEWAY_ALIVE)])
    with pytest.raises(ValueError):
        HeartbeatEvaluator([FlagProbe(GATEWAY_ALIVE), FlagProbe(TAILSCALE_UP), FlagProbe(TAILSCALE_UP)])
    hb = HeartbeatEvaluator([CallableProbe(GATEWAY_ALIVE, lambda: True), CallableProbe(TAILSCALE_UP, lambda: 1)])
    assert hb.evaluate().ok


def test_maintenance_runs_only_when_in_flight_is_zero():
    drain = DrainCoordinator()
    seen: list[int] = []
    entered, release = threading.Event(), threading.Event()

    def worker():
        with drain.track():
            entered.set()
            release.wait(5)

    th = threading.Thread(target=worker)
    th.start()
    assert entered.wait(5) and drain.in_flight == 1
    timer = threading.Timer(0.05, release.set)
    timer.start()
    result = drain.run_maintenance(lambda: seen.append(drain.in_flight) or "reconnected", timeout_s=5)
    th.join(5)
    timer.join(5)
    assert result == "reconnected" and seen == [0]
    assert not drain.draining and drain.in_flight == 0


def test_no_new_work_admitted_while_draining():
    drain = DrainCoordinator()
    assert drain.drain(timeout_s=1)
    with pytest.raises(DrainingError):
        with drain.track():
            pass
    assert drain.in_flight == 0
    drain.resume()
    with drain.track():
        assert drain.in_flight == 1


def test_drain_timeout_is_bounded_and_refuses_maintenance():
    drain = DrainCoordinator()
    ran: list[bool] = []
    with drain.track():
        with pytest.raises(DrainTimeoutError) as err:
            drain.run_maintenance(lambda: ran.append(True), timeout_s=0.05)
        assert err.value.remaining == 1 and ran == [] and not drain.draining
    with pytest.raises(ValueError):
        drain.drain(timeout_s=0)
