"""P0: the EAC client talks only to the EAC it was given, and believes only answers that EAC signed."""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import logging
import threading
import time
import traceback
from contextlib import contextmanager
from typing import Any, Callable, Iterator

import pytest

from core_os import eac as eac_mod
from core_os import secret_broker as sb
from core_os.eac import HttpEACClient
from core_os.errors import EACUnavailable

from . import contracts, payloads

SYNC, REVAL = "lock-sync-token-00000001", "lock-revalidate-token-01"
KEY = "lock-attest-key-0123456789abcdef0123"
ALLOW = b'{"verdict":"ALLOW","reason":"OK"}'
ORIGIN = "https://eac.example.com"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("EAC_ALLOWED_ORIGINS", "EAC_ATTEST_KEY", "EAC_ATTEST_KID", "EAC_TENANT_ID", "EAC_ALLOW_LOOPBACK_TEST"):
        monkeypatch.delenv(name, raising=False)


def client(base: str = ORIGIN, **kw: Any) -> HttpEACClient:
    kw.setdefault("allow_loopback", base.startswith("http://127.0.0.1"))  # local test servers only
    return HttpEACClient(base, SYNC, REVAL, timeout_s=2, **kw)


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def signature(path: str, nonce: str, sent: bytes, answer: bytes, key: str = KEY, *, kid: str = "k1",
              tenant: str = "default", issued: int = 0, expires: int = 0, decision: str = "ALLOW") -> str:
    """The wire format the Worker has to produce (eac-attest-v2), written out independently of core_os.eac."""
    msg = "\n".join(["eac-attest-v2", kid, path, nonce, tenant, str(issued), str(expires), decision,
                     hashlib.sha256(sent).hexdigest(), hashlib.sha256(answer).hexdigest()]).encode()
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()


Reply = Callable[[str, dict, bytes], tuple[int, dict, bytes]]


@contextmanager
def server(reply: Reply) -> Iterator[tuple[str, list]]:
    seen: list[tuple[str, dict, bytes]] = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None: ...

        def _any(self) -> None:
            sent = self.rfile.read(int(self.headers.get("content-length") or 0))
            seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, sent))
            status, headers, body = reply(*seen[-1])
            self.send_response(status)
            for k, v in {"content-length": str(len(body)), **headers}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _any

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}", seen
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------- where it may connect ----------------
@pytest.mark.parametrize("url", [u for u in payloads.BLOCKED_URLS if "rebind" not in u] + [
    "http://10.0.0.1:8787", "http://169.254.169.254", "http://localhost:8787", "http://127.0.0.1.nip.example/", "http://0.0.0.0:1",
    "https://intranet/", "https://eac.internal/", "https://eac.local/", "https://eac.example.com/?next=1", "https://eac.example.com/#x",
    "https://eac.example.com:0/", "https://eac.example.com:99999/", "https" + "://eac.exa\tmple.com/", "https://eac.example.com\\@evil.example/",
    " https://eac.example.com", "https://[64:ff9b::a9fe:a9fe]/", "https://\u0435ac.example.com/"])
def test_unsafe_targets_are_refused_even_when_allowlisted(url):
    with pytest.raises(EACUnavailable):
        client(url, allowed_origins=[url, ORIGIN], attest_key=KEY)


class Tripwire:
    """Stands in for the network: records what would have been sent."""

    def __init__(self) -> None:
        self.requests: list = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        raise TimeoutError


@pytest.mark.parametrize("kw,reaches", [
    ({}, False),
    ({"attest_key": KEY}, False),                                             # no allowlist
    ({"allowed_origins": [ORIGIN]}, False),                                   # no attestation key
    ({"allowed_origins": ["https://other.example.com"], "attest_key": KEY}, False),
    ({"allowed_origins": [ORIGIN + ":8443"], "attest_key": KEY}, False),      # another port is another origin
    ({"allowed_origins": ["https://example.com", "https://*.example.com"], "attest_key": KEY}, False),
    ({"allowed_origins": [ORIGIN], "attest_key": KEY}, True),
    ({"allowed_origins": [ORIGIN + ":443/"], "attest_key": KEY}, True),
])
def test_a_remote_eac_needs_an_exact_allowlist_entry_and_a_key(kw, reaches):
    c, wire = client(**kw), Tripwire()
    c._opener = wire
    for call in (lambda: c.revalidate({"job_id": "j"}), lambda: c.sync({"watermark_ms": 1, "suppression_version": 0})):
        with pytest.raises(EACUnavailable):
            call()
    assert len(wire.requests) == (2 if reaches else 0)


def test_trust_settings_can_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("EAC_ALLOWED_ORIGINS", f"https://other.example.com, {ORIGIN}")
    monkeypatch.setenv("EAC_ATTEST_KEY", KEY)
    c, wire = client(), Tripwire()
    c._opener = wire
    with pytest.raises(EACUnavailable):
        c.revalidate({"job_id": "j"})
    [req] = wire.requests
    assert req.full_url == ORIGIN + "/revalidate" and KEY not in str(req.header_items())


@pytest.mark.parametrize("key", ["short", SYNC + "x" * 0, " " * 40, REVAL])
def test_weak_or_reused_attest_key_is_refused(key):
    with pytest.raises(EACUnavailable):
        client(allowed_origins=[ORIGIN], attest_key=key)


def test_attest_key_must_differ_from_the_tokens_it_backs_up():
    long = "t" * 40
    with pytest.raises(EACUnavailable):
        HttpEACClient(ORIGIN, long, REVAL, allowed_origins=[ORIGIN], attest_key=long)


# ---------------- redirects ----------------
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("same_host", [False, True])
def test_no_redirect_is_followed(status, same_host):
    with server(lambda *a: (200, {}, ALLOW)) as (evil, stolen):
        with server(lambda *a: (status, {"location": "/elsewhere" if same_host else evil + "/revalidate"}, ALLOW)) as (base, seen):
            with pytest.raises(EACUnavailable):
                client(base).revalidate({"job_id": "j"})
    assert stolen == [] and [p for p, _, _ in seen] == ["/revalidate"]


def test_redirect_contract():
    contracts.redirects_do_not_leak(lambda base: client(base).revalidate({"job_id": "j"}), REVAL)


# ---------------- attestation ----------------
def signed(answer: bytes = ALLOW, **change: Any) -> Reply:
    def reply(path, headers, sent):
        issued = change.get("issued", now_ms())
        expires = change.get("expires", issued + 30_000)
        kid = change.get("kid", "k1")
        decision = change.get("decision", "SYNC_OK" if path == "/sync" else "ALLOW")
        sig = signature(change.get("path", path), change.get("nonce", headers.get("x-eac-nonce", "")),
                        change.get("sent", sent), change.get("signed", answer), change.get("key", KEY),
                        kid=change.get("signed_kid", kid), tenant=change.get("tenant", headers.get("x-eac-tenant", "")),
                        issued=change.get("signed_issued", issued), expires=expires, decision=decision)
        return 200, {"x-eac-signature": change.get("sig", sig), "x-eac-kid": kid, "x-eac-issued-at": str(issued),
                     "x-eac-expires-at": str(expires)}, answer
    return reply


def test_signed_answer_is_accepted_and_each_call_has_a_new_nonce():
    with server(signed()) as (base, seen):
        c = client(base, attest_key=KEY)
        assert [c.revalidate({"job_id": "j"})["verdict"] for _ in range(3)] == ["ALLOW"] * 3
    nonces = [h["x-eac-nonce"] for _, h, _ in seen]
    assert len(set(nonces)) == 3 and all(len(n) == 32 for n in nonces)
    assert KEY not in json.dumps([h for _, h, _ in seen])  # the key itself never travels


@pytest.mark.parametrize("change", [
    {"key": REVAL + "x" * 20}, {"key": REVAL}, {"nonce": "0" * 32}, {"path": "/sync"}, {"sent": b'{"job_id":"other"}'},
    {"signed": b'{"verdict":"DENY","reason":"SUPPRESSED"}'}, {"sig": ""}, {"sig": "0" * 64}, {"sig": "\u00e9" * 64},
    {"kid": "k9"}, {"kid": ""}, {"kid": "../k1"}, {"signed_kid": "k2"}, {"tenant": "other"}, {"decision": "DENY"},
    {"issued": ("now", -120_000)}, {"issued": ("now", 120_000)}, {"expires": ("now", -1)},
    {"expires": ("now", 3_600_000)}, {"signed_issued": 1}, {"issued": "soon"}])
def test_forged_replayed_or_altered_allow_is_refused(change):
    # ("now", offset) is read at run time: a time taken at collection goes stale once the suite runs 2+ minutes
    change = {k: now_ms() + v[1] if isinstance(v, tuple) and v[:1] == ("now",) else v for k, v in change.items()}
    with server(signed(**change)) as (base, _):
        with pytest.raises(EACUnavailable):
            client(base, attest_key=KEY).revalidate({"job_id": "j"})


def test_unsigned_allow_and_unsigned_sync_ack_are_refused():
    with server(lambda *a: (200, {}, b'{"ok":true,"verdict":"ALLOW","reason":"OK"}')) as (base, _):
        c = client(base, attest_key=KEY)
        for call in (lambda: c.revalidate({"job_id": "j"}), lambda: c.sync({"watermark_ms": 1, "suppression_version": 0})):
            with pytest.raises(EACUnavailable):
                call()


@pytest.mark.parametrize("body", [b"", b"[]", b"null", b"\xff\xfe", b"{", b'{"verdict":"ALLOW"' + b" " * 100_000 + b"}"])
def test_odd_or_oversized_answers_are_refused_even_when_signed(body):
    with server(signed(body)) as (base, _):
        with pytest.raises(EACUnavailable):
            client(base, attest_key=KEY).revalidate({"job_id": "j"})


# ---------------- secrets ----------------
@pytest.mark.parametrize("token", ["", "a b", "line\r\nX-Evil: 1", "caf\u00e9-token-000000", "nul\x00token"])
def test_tokens_that_could_break_a_header_are_refused_without_being_shown(token):
    with pytest.raises(EACUnavailable) as err:
        HttpEACClient(ORIGIN, SYNC, token)
    assert not token or token not in "".join(traceback.format_exception(err.value))


def test_no_secret_in_errors_reprs_exception_chains_or_logs(caplog):
    everything = []
    with server(lambda *a: (500, {}, REVAL.encode())) as (base, _):
        for c in (client(base, attest_key=KEY), client("http://127.0.0.1:1", attest_key=KEY),
                  client(allowed_origins=[ORIGIN]), client()):
            everything.append(repr(c) + str(c))
            with pytest.raises(EACUnavailable) as err:
                c.revalidate({"job_id": "j"})
            everything.append("".join(traceback.format_exception(err.value)))
            assert err.value.__context__ is None and err.value.__cause__ is None  # nothing hidden to unpack either
    with pytest.raises(EACUnavailable) as err:
        client(f"https://user:{REVAL}@eac.example.com/")
    everything.append("".join(traceback.format_exception(err.value)))
    assert not any(s in "\n".join(everything) + caplog.text for s in (SYNC, REVAL, KEY))


def test_eac_secrets_are_known_to_the_log_filter():
    client(allowed_origins=[ORIGIN], attest_key=KEY)
    record = logging.LogRecord("x", logging.INFO, "f", 1, "sent %s %s %s", (SYNC, REVAL, KEY), None)
    sb.RedactingFilter().filter(record)
    assert not any(s in record.getMessage() for s in (SYNC, REVAL, KEY))


def test_module_uses_no_default_opener():
    """urllib's module-level urlopen follows redirects; nothing in eac.py may call it."""
    import inspect
    assert "urlopen(" not in inspect.getsource(eac_mod)


def test_signed_sync_ack_is_accepted_and_carries_the_tenant():
    with server(signed(b'{"ok":true,"suppression_version":0,"watermark_ms":1}')) as (base, seen):
        client(base, attest_key=KEY, tenant_id="tenant-a").sync({"watermark_ms": 1, "suppression_version": 0})
    assert seen[0][1]["x-eac-tenant"] == "tenant-a"


def test_answer_is_checked_against_the_local_clock():
    with server(signed()) as (base, _):
        late = client(base, attest_key=KEY, clock_ms=lambda: now_ms() + 31_000)
        with pytest.raises(EACUnavailable, match="expired|skewed"):
            late.revalidate({"job_id": "j"})


def test_several_key_ids_can_be_trusted_during_a_key_change():
    with server(signed(kid="k2", key=KEY + "-two")) as (base, _):
        c = client(base, attest_keys={"k1": KEY, "k2": KEY + "-two"})
        assert c.revalidate({"job_id": "j"})["verdict"] == "ALLOW"


@pytest.mark.parametrize("kw", [{"attest_keys": {"bad kid!": KEY}}, {"attest_keys": {"k1": "short"}},
                                {"tenant_id": "Bad Tenant"}, {"tenant_id": ""}])
def test_bad_key_ids_keys_and_tenants_are_refused(kw):
    with pytest.raises(EACUnavailable):
        client(allowed_origins=[ORIGIN], **kw)


def test_loopback_without_opt_in_is_refused():
    with pytest.raises(EACUnavailable):
        client("http://127.0.0.1:1", allow_loopback=False)
