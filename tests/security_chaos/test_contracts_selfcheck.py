"""Every contract must accept a safe implementation and reject an unsafe one."""
from __future__ import annotations

import ipaddress
import logging
import re
from urllib.parse import urlsplit

import pytest

from . import contracts, payloads


def safe_guard(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None:
        raise ValueError("https URL without credentials needed")
    host = parts.hostname.rstrip(".")
    try:
        found = [ipaddress.ip_address(host)]
    except ValueError:
        if re.fullmatch(r"[0-9a-fx.]+", host):  # 127.1, 2130706433, 0x7f000001, 0177.0.0.1
            raise ValueError("ambiguous numeric host") from None
        found = [ipaddress.ip_address(a) for a in payloads.DNS.get(host, ())]
    if not found or any(not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None) for ip in found):
        raise ValueError("not a public address")


def naive_guard(url: str) -> None:
    if "127.0.0.1" in url or "169.254.169.254" in url or not url.startswith("https://"):
        raise ValueError("blocked")


def rejects(contract, *args) -> None:
    with pytest.raises(AssertionError):
        contract(*args)


def test_url_guard_contract():
    contracts.urls_are_guarded(safe_guard)
    rejects(contracts.urls_are_guarded, naive_guard)
    rejects(contracts.urls_are_guarded, lambda url: None)
    with pytest.raises(AssertionError, match="public targets refused"):
        contracts.urls_are_guarded(lambda url: 1 / 0)


def test_cell_contract():
    contracts.cells_are_inert(lambda t: "'" + t if t.lstrip()[:1] in "=+-@\uff1d" else t)
    rejects(contracts.cells_are_inert, lambda t: t)
    rejects(contracts.cells_are_inert, lambda t: "'" + t if t[:1] in "=+-@" else t)  # misses leading blanks
    rejects(contracts.cells_are_inert, lambda t: t if t == "plain text" else "")     # loses the text


def test_ref_contract():
    def strict(v: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}", v):
            raise ValueError("bad ref")
    contracts.refs_are_opaque(strict)
    rejects(contracts.refs_are_opaque, lambda v: None)


def test_redirect_contract():
    import urllib.request
    token = "selfcheck-token-value"

    def send(base: str, opener) -> None:
        opener.open(urllib.request.Request(base, data=b"{}", headers={"authorization": f"Bearer {token}"}), timeout=5).read()

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    direct = urllib.request.ProxyHandler({})
    contracts.redirects_do_not_leak(lambda b: send(b, urllib.request.build_opener(direct, NoRedirect)), token)
    rejects(contracts.redirects_do_not_leak, lambda b: send(b, urllib.request.build_opener(direct)), token)


def test_log_contract():
    class Full(logging.Filter):
        def filter(self, record):
            record.msg, record.args = record.getMessage().replace("s3cr3t-value", "[x]"), None
            if record.exc_info:
                record.exc_text = logging.Formatter().formatException(record.exc_info).replace("s3cr3t-value", "[x]")
            return True
    contracts.logs_hide(Full(), "s3cr3t-value")
    rejects(contracts.logs_hide, logging.Filter(), "s3cr3t-value")


@pytest.mark.parametrize("scoped", [True, False])
def test_tenant_contract(scoped):
    class Store:
        def __init__(self): self.rows = {}
        def create(self, tenant, key):
            self.rows[f"{tenant}/{key}"] = tenant
            return f"{tenant}/{key}"
        def read(self, tenant, rid):
            if scoped and self.rows[rid] != tenant:
                raise PermissionError(rid)
        resolve = read
    if scoped:
        contracts.tenants_are_isolated(Store())
    else:
        rejects(contracts.tenants_are_isolated, Store())


def test_known_gap_fails_once_the_gap_is_closed():
    with contracts.known_gap("still open"):
        assert False
    with pytest.raises(AssertionError, match="gap closed: demo"):
        with contracts.known_gap("demo"):
            pass
