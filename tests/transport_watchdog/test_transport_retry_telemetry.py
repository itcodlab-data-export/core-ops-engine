"""CORE-017: bounded retry on 502/503/504/timeouts only; zero retry on 401/403/429; redacted telemetry."""
from __future__ import annotations

import pytest

from core_os.transport import (AuthError, EgressConfig, HTTPResponse, ManagedHTTPClient, RateLimitError,
                               RetryPolicy, UpstreamUnavailableError, redact_headers)

from .fakes import NETWORK, TIMEOUT, FakeClock, ScriptedTransport, Sleeps

URL = "https://api.example.test/v1/items?access_token=test-secret#frag"


def make(*outcomes, events=None, policy=None):
    t, sleeps = ScriptedTransport(*outcomes), Sleeps()
    c = ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=EgressConfig("direct"), retry=policy,
                          telemetry=(events.append if events is not None else None), sleep=sleeps)
    return c, t, sleeps


@pytest.mark.parametrize("status", [401, 403])
def test_auth_errors_are_never_retried(status):
    c, t, sleeps = make(status, 200)
    with pytest.raises(AuthError) as err:
        c.request("GET", URL)
    assert err.value.status == status and len(t.calls) == 1 and sleeps.delays == []


def test_rate_limit_is_never_retried_and_carries_retry_after():
    c, t, sleeps = make(HTTPResponse(429, {"retry-after": "30"}), 200)
    with pytest.raises(RateLimitError) as err:
        c.request("GET", URL)
    assert err.value.retry_after_s == 30.0 and len(t.calls) == 1 and sleeps.delays == []


@pytest.mark.parametrize("transient", [502, 503, 504, TIMEOUT, NETWORK])
def test_transient_failures_retry_with_exponential_backoff(transient):
    c, t, sleeps = make(transient, transient, 200)
    assert c.request("GET", URL).status == 200
    assert len(t.calls) == 3 and sleeps.delays == [0.5, 1.0]


def test_retry_budget_is_bounded():
    c, t, sleeps = make(503, 503, 503, 200)
    with pytest.raises(UpstreamUnavailableError) as err:
        c.request("GET", URL)
    assert err.value.attempts == 3 and err.value.last == "http_503"
    assert len(t.calls) == 3 and sleeps.delays == [0.5, 1.0]


def test_transient_then_rate_limit_stops_at_once():
    c, t, _ = make(502, 429, 200)
    with pytest.raises(RateLimitError):
        c.request("GET", URL)
    assert len(t.calls) == 2


@pytest.mark.parametrize("status", [200, 204, 400, 404, 500])
def test_other_statuses_return_without_retry(status):
    c, t, _ = make(status, 200)
    assert c.request("GET", URL).status == status and len(t.calls) == 1


def test_backoff_policy_is_capped_and_validated():
    p = RetryPolicy(max_attempts=5, base_delay_s=1, factor=3, max_delay_s=5)
    assert [p.delay_s(n) for n in range(1, 5)] == [1, 3, 5, 5]
    assert not p.should_retry_status(429) and not p.should_retry_status(401) and p.should_retry_status(504)
    with pytest.raises(ValueError):
        RetryPolicy(max_attempts=6)
    with pytest.raises(ValueError):
        RetryPolicy(factor=0.5)


def test_telemetry_reports_latency_status_and_redacts_secrets():
    events, clock = [], FakeClock()
    t = ScriptedTransport(HTTPResponse(200, {"Set-Cookie": "sid=test-cookie", "X-Request-Id": "r1"}))
    orig = t.perform

    def slow(request, **kw):
        clock.advance(0.25)
        return orig(request, **kw)

    t.perform = slow
    c = ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=EgressConfig("direct"), telemetry=events.append, clock=clock)
    c.request("GET", URL, headers={"Authorization": "Bearer test-secret", "X-Api-Key": "test-key",
                                   "Accept": "application/json"})
    (ev,) = events
    assert ev.status == 200 and ev.outcome == "ok" and ev.latency_ms == 250.0 and ev.attempt == 1
    assert ev.target == "api.example.test/v1/items" and ev.account_ref != "acct-1"
    assert ev.request_headers == {"Authorization": "[REDACTED]", "X-Api-Key": "[REDACTED]",
                                  "Accept": "application/json"}
    assert ev.response_headers == {"Set-Cookie": "[REDACTED]", "X-Request-Id": "r1"}
    assert "test-secret" not in repr(ev) and "test-cookie" not in repr(ev) and "acct-1" not in repr(ev)


def test_telemetry_records_each_attempt_and_a_broken_hook_never_breaks_requests():
    events = []
    c, _, _ = make(TIMEOUT, 503, 200, events=events)
    c.request("GET", URL)
    assert [(e.attempt, e.status, e.outcome) for e in events] == [(1, None, "timeout"), (2, 503, "transient"),
                                                                    (3, 200, "ok")]

    def boom(_):
        raise RuntimeError("sink down")

    t = ScriptedTransport(200)
    assert ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=EgressConfig("direct"),
                             telemetry=boom).request("GET", URL).status == 200
    assert redact_headers({"Proxy-Authorization": "x", "X-Session-Id": "y", "Content-Type": "z"}) == {
        "Proxy-Authorization": "[REDACTED]", "X-Session-Id": "[REDACTED]", "Content-Type": "z"}
