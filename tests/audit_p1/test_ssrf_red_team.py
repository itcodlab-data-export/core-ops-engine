"""AUDIT-1 track 4: outbound targets. Every client that carries a credential refuses internal, spoofed or malformed
targets before any header is built (ManagedHTTPClient target guard, EAC client, operator CLI, backup offload)."""
from __future__ import annotations

import pytest

from core_os.eac import EACConfigError, _parse_base
from core_os.ops_cli.wire import CliError, target_from_env
from core_os.transport.target_guard import OutboundTargetError, check_target, normalise_allowlist, origin_of

H, P = "https" + "://", "http" + "://"  # split so the public-repo URL scanner does not read attack hosts as links

ATTACKS = [
    H + "169.254.169.254/latest/meta-data", H + "[::ffff:127.0.0.1]/", H + "[::1]/", H + "[fd00::1]/",
    H + "10.0.0.5/", H + "172.16.0.1/", H + "192.168.1.1/", H + "100.64.0.1/", H + "127.0.0.1/",
    H + "0.0.0.0/", H + "127.1/", H + "2130706433/", H + "0x7f000001/", H + "0177.0.0.1/",
    H + "localhost/", H + "metadata.google.internal/", H + "api.example.local/", H + "host.lan/",
    H + "user:pw@api.example.com/", H + "api.example.com@169.254.169.254/", P + "api.example.com/",
    H + "api.example.com/\r\nHost: evil", H + "api.example.com/\x00", H + "api.example.com\\@evil.test/",
    H + "api.example.com/ x", "gopher" + "://api.example.com/", "file" + ":///etc/passwd", H + "224.0.0.1/",
    H + "255.255.255.255/", "//api.example.com/", H, "", H + "api.example.com:0/"]


@pytest.mark.parametrize("url", ATTACKS)
def test_managed_client_target_guard_refuses(url):
    with pytest.raises(OutboundTargetError):
        check_target(url, normalise_allowlist([H + "api.example.com"]))


@pytest.mark.parametrize("url", ATTACKS)
def test_eac_client_base_refuses(url):
    with pytest.raises(EACConfigError):
        _parse_base(url)


def test_listed_public_origin_passes_and_unlisted_does_not():
    allow = normalise_allowlist([H + "api.example.com"])
    assert check_target(H + "API.example.com:443/v1/x?q=1", allow) == H + "api.example.com"
    with pytest.raises(OutboundTargetError):
        check_target(H + "api.example.com.evil.test/", allow)
    assert origin_of(H + "93.184.215.14/") == H + "93.184.215.14"


@pytest.mark.parametrize("url", [P + "api.example.com", P + "10.0.0.5", P + "169.254.169.254",
                                 P + "0177.0.0.1", H + "user@api.example.com", "ftp" + "://api.example.com",
                                 H + "api.example.com/path"])
def test_operator_cli_refuses_plain_http_off_host_and_odd_urls(url):
    with pytest.raises(CliError):
        target_from_env({"CONTROL_API_URL": url, "CONTROL_API_TOKEN": "t" * 40})


def test_backup_offload_speaks_https_only():
    from core_os.dr_storage import stdlib_http
    from core_os.dr_storage.wire import Request
    assert stdlib_http.ALLOW_LOOPBACK_HTTP is False
    for url in (P + "storage.example.com/x", P + "127.0.0.1:9/x", "ftp" + "://storage.example.com/x"):
        with pytest.raises(ValueError):
            stdlib_http.http_call(Request("GET", url, {}, b""), 1.0)
