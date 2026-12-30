"""CORE-018: GATEWAY_DEGRADED auto-pause and zero-PII alerts (URL from env only)."""
from __future__ import annotations

import json

from core_os.watchdog import (ALERT_URL_ENV, GATEWAY_ALIVE, GATEWAY_DEGRADED, HEALTHY, TAILSCALE_UP, AlertEmitter,
                              BreakerConfig, GatewayBreaker, HeartbeatEvaluator, build_payload)

from .fakes import FakeClock, FlagProbe, RecordingPoster

ENV = {ALERT_URL_ENV: "https://alerts.example.test/topic"}
AT = 1_798_000_000.0


def heartbeats(alive=True, tail=True):
    return HeartbeatEvaluator([FlagProbe(GATEWAY_ALIVE, ok=alive), FlagProbe(TAILSCALE_UP, ok=tail)],
                              clock=FakeClock())


def breaker(poster, paused, **cfg):
    return GatewayBreaker(BreakerConfig(**cfg), alerts=AlertEmitter(poster, env=ENV),
                          on_pause=paused.append, clock=lambda: AT)


def test_sustained_probe_failures_trip_and_auto_pause_once():
    poster, paused = RecordingPoster(), []
    b = breaker(poster, paused)
    bad = heartbeats(tail=False)
    assert b.record_heartbeat(bad.evaluate()) == HEALTHY
    assert b.record_heartbeat(bad.evaluate()) == HEALTHY
    assert b.record_heartbeat(bad.evaluate()) == GATEWAY_DEGRADED
    b.record_heartbeat(bad.evaluate())
    assert b.paused and b.reason == "PROBE_FAILURES" and paused == ["PROBE_FAILURES"]
    (url, body, _), = poster.posts
    data = json.loads(body)
    assert url == ENV[ALERT_URL_ENV] and data["event"] == GATEWAY_DEGRADED and data["failed_probes"] == [TAILSCALE_UP]


def test_one_blip_does_not_trip():
    b = breaker(RecordingPoster(), [])
    b.record_heartbeat(heartbeats(alive=False).evaluate())
    b.record_heartbeat(heartbeats().evaluate())
    b.record_heartbeat(heartbeats(alive=False).evaluate())
    b.record_heartbeat(heartbeats(alive=False).evaluate())
    assert b.state == HEALTHY


def test_high_error_ratio_trips_after_min_sample():
    paused = []
    b = breaker(RecordingPoster(), paused, min_sample=10)
    for i in range(9):
        b.record_request(ok=False, latency_ms=10)
    assert b.state == HEALTHY
    b.record_request(ok=False, latency_ms=10)
    assert b.state == GATEWAY_DEGRADED and paused == ["ERROR_RATIO"]


def test_latency_spike_trips():
    poster, paused = RecordingPoster(), []
    b = breaker(poster, paused, min_sample=5, baseline_latency_ms=100, latency_spike_ratio=2)
    for _ in range(5):
        b.record_request(ok=True, latency_ms=250)
    assert b.reason == "LATENCY_SPIKE" and json.loads(poster.posts[0][1])["latency_ratio"] == 2.5


def test_resume_only_after_healthy_heartbeat():
    b = breaker(RecordingPoster(), [])
    bad = heartbeats(alive=False)
    for _ in range(3):
        b.record_heartbeat(bad.evaluate())
    assert b.paused and not b.resume()
    b.record_heartbeat(heartbeats().evaluate())
    assert b.paused and b.resume() and b.state == HEALTHY


def test_alert_payload_is_allowlisted_zero_pii():
    payload = build_payload("ERROR_RATIO", AT, error_ratio=0.6, account_id="acct-secret", host="gw.example.test",
                            failed_probes=[GATEWAY_ALIVE, "someone@example.test"], token="test-token")
    assert set(payload) == {"event", "reason", "source", "at", "error_ratio", "failed_probes"}
    assert payload["failed_probes"] == [GATEWAY_ALIVE] and payload["source"].startswith("core-ops-engine")
    text = json.dumps(payload)
    for leak in ("acct-secret", "gw.example.test", "someone@", "test-token"):
        assert leak not in text


def test_ntfy_format_and_alert_url_from_env_only():
    poster = RecordingPoster()
    res = AlertEmitter(poster, env=ENV, style="ntfy").emit_degraded("PROBE_FAILURES", at=AT)
    (url, body, headers), = poster.posts
    assert res.posted and body.decode() == "GATEWAY_DEGRADED: PROBE_FAILURES at 2026-12-23T04:26:40Z"
    assert headers["Title"] == "Gateway degraded" and url == ENV[ALERT_URL_ENV]
    assert AlertEmitter(poster, env={}).emit_degraded("ERROR_RATIO", at=AT).reason == "ALERT_URL_UNSET"
    insecure = AlertEmitter(poster, env={ALERT_URL_ENV: "http://alerts.example.test/t"})
    assert insecure.emit_degraded("ERROR_RATIO", at=AT).reason == "ALERT_URL_NOT_HTTPS"
    assert len(poster.posts) == 1


def test_alert_failure_never_blocks_the_pause():
    paused = []
    b = GatewayBreaker(BreakerConfig(probe_failures_to_trip=1), alerts=AlertEmitter(RecordingPoster(fail=True), env=ENV),
                       on_pause=paused.append, clock=lambda: AT)
    b.record_heartbeat(heartbeats(alive=False).evaluate())
    assert b.paused and paused == ["PROBE_FAILURES"]
