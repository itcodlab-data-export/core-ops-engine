"""Each property of the network clients: present passes, taken away fails."""
from __future__ import annotations

import hashlib

import pytest

from core_os.shift_parity_guard import network_audit as na

GOOD = '''
import urllib.error
import urllib.request
from core_os.dr_storage.wire import Request, Response

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

def http_call(request, timeout_s):
    if not request.url.startswith(("https://", "http://127.0.0.1:")):
        raise ValueError("address not allowed")
    with _OPENER.open(request.url, timeout=timeout_s) as answer:
        return answer.read(1000)
'''


def test_a_client_with_every_property_passes():
    assert na.failed(GOOD) == []
    assert na.failed(GOOD.replace("_NoRedirect)\n\ndef", "_NoRedirect())\n\ndef")) == []


@pytest.mark.parametrize("old,new,check", [
    ("import urllib.error", "import socket", "KNOWN_IMPORTS_ONLY"), ("import urllib.error", "from requests import get", "KNOWN_IMPORTS_ONLY"),
    ("import urllib.error", "import urllib", "KNOWN_IMPORTS_ONLY"), ("import urllib.error", "x = __import__('socket')", "KNOWN_IMPORTS_ONLY"),
    ("import urllib.error", "exec('')", "KNOWN_IMPORTS_ONLY"), ("import urllib.error", "import os", "KNOWN_IMPORTS_ONLY"),
    ("import urllib.error", "urllib.request.urlopen", "OWN_OPENER_ONLY"), ("import urllib.error", "from urllib.request import urlopen\nurlopen", "OWN_OPENER_ONLY"),
    ("import urllib.error", "urllib.request.install_opener", "OWN_OPENER_ONLY"),
    ("return None", "return super().redirect_request(*args)", "REDIRECTS_REFUSED"), (", _NoRedirect)", ")", "REDIRECTS_REFUSED"),
    ("HTTPRedirectHandler", "BaseHandler", "REDIRECTS_REFUSED"), ("def redirect_request", "def other", "REDIRECTS_REFUSED"),
    ("        return None\n", "        return None\n    def http_error_302(self, *a):\n        return 1\n", "REDIRECTS_REFUSED"),
    ("urllib.request.ProxyHandler({}), ", "", "PROXY_ENV_IGNORED"), ("ProxyHandler({})", "ProxyHandler()", "PROXY_ENV_IGNORED"),
    ("ProxyHandler({})", "ProxyHandler({'http': 'x'})", "PROXY_ENV_IGNORED"),
    ("read(1000)", "read()", "ANSWER_SIZE_CAPPED"), ("return answer.read(1000)", "return answer", "ANSWER_SIZE_CAPPED"),
    (", timeout=timeout_s", "", "TIMEOUT_SET"),
    ('"https://", "http://127.0.0.1:"', '"https://", "http://"', "SCHEME_CHECKED"), ('"https://", "http://127.0.0.1:"', '"https://", "file:"', "SCHEME_CHECKED"),
    ('"http://127.0.0.1:"', '"http://127.0.0.1"', "SCHEME_CHECKED"), ("if not request", "if request", "SCHEME_CHECKED"),
    ('raise ValueError("address not allowed")', "pass", "SCHEME_CHECKED"), ('("https://", "http://127.0.0.1:")', "ALLOWED", "SCHEME_CHECKED"),
    ('("https://", "http://127.0.0.1:")', "()", "SCHEME_CHECKED")])
def test_each_property_is_noticed_when_it_is_gone(old, new, check):
    assert GOOD.count(old) >= 1
    assert check in na.failed(GOOD.replace(old, new, 1))


def test_two_openers_or_broken_code_do_not_pass():
    assert {"REDIRECTS_REFUSED", "PROXY_ENV_IGNORED"} <= set(na.failed(GOOD + "\nother = urllib.request.build_opener()\n"))
    assert na.failed("def (") == na.failed("\0") == ["UNREADABLE"]


def put(root, path, text=GOOD):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8")


@pytest.mark.parametrize("client", na.CLIENTS, ids=lambda c: c.name)
def test_only_a_person_can_approve_and_only_these_bytes(tmp_path, client):
    assert na.review(tmp_path)[client.name]["status"] == "NOT_HERE"
    put(tmp_path, client.parked)
    digest = hashlib.sha256(GOOD.encode()).hexdigest()
    first = na.review(tmp_path)[client.name]
    assert (first["status"], first["same_as_audited"], first["sha256"]) == ("NEEDS_APPROVAL", False, digest)
    assert na.review(tmp_path, {client.name: digest})[client.name]["status"] == "APPROVED"
    put(tmp_path, client.parked, GOOD + "# one more line\n")
    assert na.review(tmp_path, {client.name: digest})[client.name]["status"] == "NEEDS_APPROVAL"


@pytest.mark.parametrize("client", na.CLIENTS, ids=lambda c: c.name)
def test_an_approval_does_not_cover_a_failing_file_or_two_copies(tmp_path, client):
    bad = GOOD.replace("ProxyHandler({})", "ProxyHandler()")
    put(tmp_path, client.active, bad)
    got = na.review(tmp_path, {client.name: hashlib.sha256(bad.encode()).hexdigest()})[client.name]
    assert (got["status"], got["failed"]) == ("CHANGES_NEEDED", ["PROXY_ENV_IGNORED"])
    put(tmp_path, client.parked)
    assert na.review(tmp_path)[client.name]["status"] == "IN_BOTH_PLACES"


def test_the_cli_address_is_checked_before_its_client():
    cli, storage = na.CLIENTS
    assert set(na.CHECKS) - set(cli.checks) == {"SCHEME_CHECKED"} and set(storage.checks) == set(na.CHECKS)
