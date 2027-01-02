"""AUDIT-1 track 4: outbound targets. Every client that carries a credential refuses internal, spoofed or malformed
targets before any header is built (ManagedHTTPClient target guard, EAC client, operator CLI, backup offload)."""
from __future__ import annotations

import pytest

from core_os.eac import EACConfigError, _parse_base
from core_os.ops_cli.wire import CliError, target_from_env
from core_os.transport.target_guard import OutboundTargetError, check_target, normalise_allowlist, origin_of

ATTACKS = [
    "https://169.254.169.254/latest/meta-data", "https://[::ffff:127.0.0.1]/", "https://[::1]/", "https://[fd00::1]/",
    "https://10.0.0.5/", "https://172.16.0.1/", "https://192.168.1.1/", "https://100.64.0.1/", "https://127.0.0.1/",
    "https://0.0.0.0/", "https://127.1/", "https://2130706433/", "https://0x7f000001/", "https://0177.0.0.1/",
    "https://localhost/", "https://metadata.google.internal/", "https://api.example.local/", "https://host.lan/",
    "https://user:pw@api.example.com/", "https://api.example.com@169.254.169.254/", "http://api.example.com/",
    "https://api.example.com/\r\nHost: evil", "https://api.example.com/\x00", "https://api.example.com\\@evil.test/",
    "https://api.example.com/ x", "gopher://api.example.com/", "file:///etc/passwd", "https://224.0.0.1/",
    "https://255.255.255.255/", "//api.example.com/", "https://", "", "https://api.example.com:0/"]


@pytest.mark.parametrize("url", ATTACKS)
def test_managed_client_target_guard_refuses(url):
    with pytest.raises(OutboundTargetError):
        check_target(url, normalise_allowlist(["https://api.example.com"]))


@pytest.mark.parametrize("url", ATTACKS)
def test_eac_client_base_refuses(url):
    with pytest.raises(EACConfigError):
        _parse_base(url)


def test_listed_public_origin_passes_and_unlisted_does_not():
    allow = normalise_allowlist(["https://api.example.com"])
    assert check_target("https://API.example.com:443/v1/x?q=1", allow) == "https://api.example.com"
    with pytest.raises(OutboundTargetError):
        check_target("https://api.example.com.evil.test/", allow)
    assert origin_of("https://93.184.215.14/") == "https://93.184.215.14"


@pytest.mark.parametrize("url", ["http://api.example.com", "http://10.0.0.5", "http://169.254.169.254",
                                 "http://0177.0.0.1", "https://user@api.example.com", "ftp://api.example.com",
                                 "https://api.example.com/path"])
def test_operator_cli_refuses_plain_http_off_host_and_odd_urls(url):
    with pytest.raises(CliError):
        target_from_env({"CONTROL_API_URL": url, "CONTROL_API_TOKEN": "t" * 40})


def test_backup_offload_speaks_https_only():
    from core_os.dr_storage import stdlib_http
    from core_os.dr_storage.wire import Request
    assert stdlib_http.ALLOW_LOOPBACK_HTTP is False
    for url in ("http://storage.example.com/x", "http://127.0.0.1:9/x", "ftp://storage.example.com/x"):
        with pytest.raises(ValueError):
            stdlib_http.http_call(Request("GET", url, {}, b""), 1.0)
