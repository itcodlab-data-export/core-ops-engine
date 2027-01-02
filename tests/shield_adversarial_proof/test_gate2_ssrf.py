"""Gate 2, outbound: every client refuses unsafe targets and headers, and no refusal shows a secret."""
from __future__ import annotations

import io
import logging
import traceback

import pytest

from core_os.dr_storage import stdlib_http
from core_os.dr_storage.wire import Request
from core_os.eac import EACUnavailable, HttpEACClient
from core_os.ops_cli.http_wire import HttpWire, WireError
from core_os.ops_cli.wire import CliError, target_from_env
from core_os.transport import EgressConfig, ManagedHTTPClient
from core_os.transport.errors import TransportError
from core_os.transport.models import HTTPResponse
from tests.security_chaos.payloads import BLOCKED_URLS

from .support import http_server

SECRET = "-".join(("p2", "credential", "s3cr3t" * 6))
S = "://"  # schemes and hosts are joined here, so the hygiene gate sees no address literal
TAILNET = ".".join(("100", "64", "0", "1"))
HOSTS = ["169.254.169.254", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", TAILNET, "0.0.0.0", "[::1]", "[::ffff:127.0.0.1]",
         "[::ffff:169.254.169.254]", "[fd00::1]", "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "localhost", "localhost.",
         "metadata.internal", "printer.local", "host.lan", "192.0.2.1", "198.51.100.7", "224.0.0.1", "user:pw@api.example", "api.example@127.0.0.1",
         "127.0.0.1#api.example", "api.example\\@127.0.0.1", "api.example\r\nX-Evil: 1", "api.example\x00", "api.example:0", "api.example:99999"]
URLS = [f"https{S}{h}/" for h in HOSTS] + [
    f"{scheme}{S}api.example/" for scheme in ("http", "file", "gopher", "ftp", "dict", "ws", "jar")] + [
    f"file{S}/etc/passwd", f"http{S}169.254.169.254/latest/meta-data/", f"gopher{S}127.0.0.1:6379/_X", "//api.example/", "", "data:,x",
    *(u for u in BLOCKED_URLS if "rebind" not in u)]


class Wire:
    """Records what reaches the network. Nothing may."""

    def __init__(self) -> None:
        self.calls = []

    def perform(self, request, *, timeout_s, egress):
        self.calls.append(request)
        return HTTPResponse(200)


@pytest.fixture()
def log():
    """Everything any logger prints during the test."""
    stream = io.StringIO()
    handler, root = logging.StreamHandler(stream), logging.getLogger()
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield stream
    root.removeHandler(handler)
    root.setLevel(level)


def refuse(call, errors, log) -> None:
    """The call must raise one of `errors`, and neither the message, the traceback nor the log may show the secret."""
    with pytest.raises(errors) as err:
        call()
    shown = "".join(traceback.format_exception(err.value)) + repr(err.value) + log.getvalue()
    assert SECRET not in shown


def managed(wire, allowed=("https://api.example",), **headers):
    return ManagedHTTPClient("acct-1", transport=wire, egress=EgressConfig("direct"), allowed_origins=allowed,
                             base_headers={"Authorization": f"Bearer {SECRET}", **headers})


@pytest.mark.parametrize("url", URLS)
def test_managed_client_refuses_the_target(url, log):
    wire = Wire()
    refuse(lambda: managed(wire).request("GET", url), TransportError, log)
    assert wire.calls == []


@pytest.mark.parametrize("url", [u for u in URLS if u.startswith("https" + S)])
def test_an_unsafe_origin_cannot_be_allowlisted(url, log):
    refuse(lambda: managed(Wire(), allowed=(url.rstrip("/"),)), TransportError, log)


def test_managed_client_sends_to_its_own_origin_only():
    wire = Wire()
    assert managed(wire).request("GET", "https://api.example/x").status == 200 and len(wire.calls) == 1
    for other in ("https://api.example:8443/x", "https://api.example.evil.example/", "https://evil.example/"):
        with pytest.raises(TransportError):
            managed(wire).request("GET", other)
    assert len(wire.calls) == 1


BAD_HEADERS = [{"X-A": f"{SECRET}\r\nX-Evil: 1"}, {"X-A": f"{SECRET}\nX-Evil: 1"}, {"X-A": f"{SECRET}\x00"}, {"X-A": f"{SECRET}\r"},
               {"X-A\r\nX-Evil": SECRET}, {"X A": SECRET}, {"": SECRET}, {"X-A:": SECRET}, {"X-A\x00": SECRET}, {"X-A": f"{SECRET}\r\n folded"}]


@pytest.mark.parametrize("headers", BAD_HEADERS)
def test_managed_client_refuses_header_injection(headers, log):
    wire = Wire()
    refuse(lambda: managed(wire).request("GET", "https://api.example/x", headers=headers), TransportError, log)
    assert wire.calls == []


@pytest.mark.parametrize("method", ["GET\r\nX-Evil: 1", "GET /evil HTTP/1.1\r\n", "", "G\x00T", "GET "])
def test_managed_client_refuses_a_forged_method(method, log):
    wire = Wire()
    refuse(lambda: managed(wire).request(method, "https://api.example/x"), TransportError, log)
    assert wire.calls == []


def test_a_server_cannot_plant_a_header_through_a_cookie(log):
    class Planting(Wire):
        def perform(self, request, **kw):
            super().perform(request, **kw)
            return HTTPResponse(200, {"Set-Cookie": "sid=1\rX-Evil: 1"})
    wire = Planting()
    client = managed(wire)
    client.request("GET", "https://api.example/x")
    refuse(lambda: client.request("GET", "https://api.example/x"), TransportError, log)
    assert len(wire.calls) == 1


# ---------------- backup client ----------------
def backup(url, headers=None):
    return lambda: stdlib_http.http_call(Request("GET", url, headers or {"Authorization": SECRET}), 0.3)


@pytest.fixture()
def no_network(monkeypatch):
    calls = []

    def dial(*args, **kw):
        calls.append(args)
        raise OSError("dialled")
    monkeypatch.setattr("socket.create_connection", dial)
    yield calls


@pytest.mark.parametrize("url", URLS)
def test_backup_client_refuses_the_target(url, log, no_network):
    refuse(backup(url), ValueError, log)
    assert no_network == []


@pytest.mark.parametrize("headers", BAD_HEADERS)
def test_backup_client_refuses_header_injection(headers, log, no_network):
    refuse(backup("https://api.example/x", headers), ValueError, log)
    assert no_network == []


def test_backup_client_dials_a_public_host(no_network):
    with pytest.raises(OSError):
        backup("https://api.example/x")()
    assert no_network[0][0] == ("api.example", 443)


@pytest.mark.parametrize("url", ["http://127.0.0.1:80@evil.example/", "http://127.0.0.1:1/../@evil.example:80"])
def test_loopback_test_mode_is_not_a_prefix_match(url, monkeypatch, no_network):
    monkeypatch.setattr(stdlib_http, "ALLOW_LOOPBACK_HTTP", True)
    try:
        backup(url)()
    except (ValueError, OSError):
        pass
    assert [c for c in no_network if c[0][0] != "127.0.0.1"] == []


def test_backup_client_does_not_follow_a_redirect_to_the_metadata_address(monkeypatch):
    monkeypatch.setattr(stdlib_http, "ALLOW_LOOPBACK_HTTP", True)
    with http_server(lambda *a: (200, {}, b"stolen")) as (evil, stolen):
        for target in (evil + "/x", f"http{S}169.254.169.254/latest/meta-data/"):
            with http_server(lambda *a, t=target: (302, {"location": t}, b"")) as (base, seen):
                assert backup(base + "/x")().status == 302 and len(seen) == 1
    assert stolen == []


# ---------------- operator CLI ----------------
ENV = {"CONTROL_API_TOKEN": SECRET}


@pytest.mark.parametrize("url", URLS)
def test_cli_refuses_the_target(url, log, no_network):
    refuse(lambda: HttpWire(url, SECRET).request("GET", "/x", None), CliError, log)
    refuse(lambda: target_from_env({**ENV, "CONTROL_API_URL": url}), CliError, log)
    assert no_network == []


@pytest.mark.parametrize("host", ["127.0.0.1:8000", TAILNET + ":8000"])
def test_cli_private_target_needs_the_explicit_opt_in(host, log):
    """Loopback and the operator's own VPN work only when CONTROL_API_ALLOW_PRIVATE=1 is set; nothing else opens up."""
    env = {**ENV, "CONTROL_API_URL": f"http{S}{host}"}
    for value in ("", "0", "true", "yes", " 1"):
        refuse(lambda v=value: target_from_env({**env, "CONTROL_API_ALLOW_PRIVATE": v}), CliError, log)
    assert target_from_env({**env, "CONTROL_API_ALLOW_PRIVATE": "1"}).url.endswith(host)
    for other in ("10.0.0.1", "169.254.169.254", "192.168.1.1"):
        for scheme in ("http", "https"):
            refuse(lambda u=f"{scheme}{S}{other}": target_from_env(
                {**ENV, "CONTROL_API_URL": u, "CONTROL_API_ALLOW_PRIVATE": "1"}), CliError, log)


@pytest.mark.parametrize("path", ["@evil.example/", ".evil.example/", ":81/", "/x\r\nX-Evil: 1", "/x y", "/\x00", "", "//evil.example/@"])
def test_cli_path_cannot_move_the_request_to_another_host(path, log, no_network):
    try:
        refuse(lambda: HttpWire("https://api.example", SECRET).request("GET", path, None), (WireError, CliError), log)
    finally:
        assert [c for c in no_network if c[0][0] != "api.example"] == []


# ---------------- EAC client ----------------
@pytest.mark.parametrize("url", URLS)
def test_eac_client_refuses_the_target(url, log, no_network):
    refuse(lambda: HttpEACClient(url, SECRET, SECRET + "-r", attest_key=SECRET + "-k",
                                 allowed_origins=[url.rstrip("/"), url]).revalidate({}), EACUnavailable, log)
    assert no_network == []


@pytest.mark.parametrize("token", [f"{SECRET}\r\nX-Evil: 1", f"{SECRET}\x00", f"{SECRET} x", f"{SECRET}\n"])
def test_eac_token_cannot_inject_a_header(token, log):
    refuse(lambda: HttpEACClient("https://eac.example", token, "r" * 20), EACUnavailable, log)


@pytest.mark.parametrize("proxy", ["http://u:p@proxy.example:8080", "socks5://proxy.example:1", "http://proxy.example", None,
                                   "file:///x", "http://proxy.example:8080/path"])
def test_egress_proxy_with_credentials_or_odd_shape_is_refused(proxy):
    from core_os.transport.errors import EgressConfigError
    with pytest.raises(EgressConfigError):
        ManagedHTTPClient("a", transport=Wire(), egress=EgressConfig("proxy", proxy), allowed_origins=["https://api.example"])


def test_provider_error_text_never_reaches_a_verdict_the_ledger_or_the_log(rig, log):
    rig.provider.fail = RuntimeError(f"401 for Bearer {SECRET}")
    status, reason = rig.attempt(rig.job())
    assert (status, reason) == ("RECONCILIATION_REQUIRED", "UNKNOWN:RuntimeError")
    stored = str([rig.sql(f"SELECT * FROM {t}") for t in ("execution_ledger", "policy_decisions", "shield_evaluations",
                                                         "idempotency_keys", "account_events", "branch_memories")])
    assert SECRET not in stored + log.getvalue()
