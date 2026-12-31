"""CORE-017: per-account isolation, 15 s timeout, fail-closed egress."""
from __future__ import annotations

import pytest

from core_os.transport import (DEFAULT_TIMEOUT_S, EgressConfig, EgressConfigError, HTTPResponse, ManagedHTTPClient,
                               SessionRegistry, egress_from_env, validate_egress)

from .fakes import ScriptedTransport

DIRECT = EgressConfig("direct")


def test_registry_gives_each_account_its_own_client_and_transport():
    made: dict[str, ScriptedTransport] = {}

    def factory(acct):
        made[acct] = ScriptedTransport(HTTPResponse(200, {"Set-Cookie": f"sid={acct}-cookie; HttpOnly"}), 200)
        return made[acct]

    reg = SessionRegistry(factory, lambda acct: DIRECT, base_headers=lambda a: {"X-Account-Label": a},
                          allowed_origins=["https://api.example.test"])
    a, b = reg.get("acct-a"), reg.get("acct-b")
    assert a is not b and reg.get("acct-a") is a
    assert made["acct-a"] is not made["acct-b"]
    a.request("GET", "https://api.example.test/v1/me")
    b.request("GET", "https://api.example.test/v1/me")
    a.request("GET", "https://api.example.test/v1/me")
    b.request("GET", "https://api.example.test/v1/me")
    assert a.cookies == {"sid": "acct-a-cookie"} and b.cookies == {"sid": "acct-b-cookie"}
    a_second = made["acct-a"].calls[1][0].headers
    b_second = made["acct-b"].calls[1][0].headers
    assert a_second["Cookie"] == "sid=acct-a-cookie" and b_second["Cookie"] == "sid=acct-b-cookie"
    assert a_second["X-Account-Label"] == "acct-a" and b_second["X-Account-Label"] == "acct-b"
    assert reg.accounts() == ["acct-a", "acct-b"]
    assert reg.close("acct-a") and not reg.close("acct-a")


def test_per_request_headers_do_not_leak_into_client_or_other_accounts():
    ta, tb = ScriptedTransport(200, 200), ScriptedTransport(200)
    a = ManagedHTTPClient("acct-a", allowed_origins=["https://api.example.test"], transport=ta, egress=DIRECT)
    b = ManagedHTTPClient("acct-b", allowed_origins=["https://api.example.test"], transport=tb, egress=DIRECT)
    a.request("POST", "https://api.example.test/x", headers={"Authorization": "Bearer test-a"}, body=b"{}")
    a.request("GET", "https://api.example.test/x")
    b.request("GET", "https://api.example.test/x")
    assert "Authorization" not in ta.calls[1][0].headers
    assert "Authorization" not in tb.calls[0][0].headers
    assert a.headers == {} and b.cookies == {}


def test_default_timeout_is_15s_and_capped():
    t = ScriptedTransport(200)
    client = ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=DIRECT)
    client.request("GET", "https://api.example.test/")
    assert DEFAULT_TIMEOUT_S == 15.0 and t.calls[0][1] == 15.0
    with pytest.raises(ValueError):
        ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=DIRECT, timeout_s=30)
    with pytest.raises(ValueError):
        ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=DIRECT, timeout_s=0)


@pytest.mark.parametrize("cfg", [
    None,
    EgressConfig(""),
    EgressConfig("rotate"),
    EgressConfig("direct", "http://proxy.example.test:8080"),
    EgressConfig("proxy"),
    EgressConfig("proxy", "socks5://proxy.example.test:1080"),
    EgressConfig("proxy", "http://proxy.example.test"),
    EgressConfig("proxy", "http://user:pw@proxy.example.test:8080"),
    EgressConfig("proxy", "http://proxy.example.test:8080/path?x=1"),
    EgressConfig("proxy", "http://proxy.example.test:99999"),
    EgressConfig("proxy", "not a url"),
])
def test_bad_or_missing_egress_fails_closed_before_any_request(cfg):
    t = ScriptedTransport(200)
    with pytest.raises(EgressConfigError):
        ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=cfg)
    assert t.calls == []


def test_registry_refuses_account_without_egress_and_stores_nothing():
    reg = SessionRegistry(lambda a: ScriptedTransport(200), lambda a: None)
    with pytest.raises(EgressConfigError):
        reg.get("acct-x")
    assert reg.accounts() == []


def test_valid_proxy_and_env_egress():
    cfg = validate_egress(EgressConfig("proxy", "https://proxy.example.test:3128"))
    t = ScriptedTransport(200)
    ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=t, egress=cfg).request("GET", "https://api.example.test/")
    assert t.calls[0][2] is cfg and cfg.is_proxy
    env = {"CORE_OS_EGRESS_MODE_ACCT_1": "direct"}
    assert egress_from_env("acct-1", env) == EgressConfig("direct")
    with pytest.raises(EgressConfigError):
        egress_from_env("acct-2", env)


# ---------------- D2: outbound target guard (SSRF) ----------------
from core_os.transport.target_guard import OutboundTargetError, origin_of  # noqa: E402
from tests.security_chaos import contracts  # noqa: E402


def test_target_guard_meets_the_url_contract():
    contracts.urls_are_guarded(origin_of, needs_dns=False)


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data/", "https://10.0.0.1/x", "https://127.1/",
                                 "https://api.example.test.evil.example/x", "https://other.example.test/x",
                                 "https://user:pw@api.example.test/x", "https://api.example.test:8443/x"])
def test_unlisted_or_unsafe_targets_never_see_the_token(url):
    calls = []

    class Spy:
        def perform(self, req, *, timeout_s, egress):
            calls.append(req)
            raise AssertionError("sent")

    c = ManagedHTTPClient("acct-1", allowed_origins=["https://api.example.test"], transport=Spy(), egress=DIRECT,
                          base_headers={"Authorization": "Bearer test-a"})
    with pytest.raises(OutboundTargetError):
        c.request("GET", url)
    assert calls == []


def test_no_allowlist_means_no_send():
    class Spy:
        def perform(self, req, *, timeout_s, egress):
            raise AssertionError("sent")

    with pytest.raises(OutboundTargetError):
        ManagedHTTPClient("acct-1", transport=Spy(), egress=DIRECT).request("GET", "https://api.example.test/")


@pytest.mark.parametrize("entry", ["https://api.example.test/path", "http://api.example.test", "https://10.0.0.1"])
def test_allowlist_entries_must_be_bare_public_https_origins(entry):
    with pytest.raises(OutboundTargetError):
        ManagedHTTPClient("acct-1", allowed_origins=[entry], transport=None, egress=DIRECT)
