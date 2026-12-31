"""Reusable security contracts. Each takes the thing under test, so any branch can hook in its own code.

A contract raises AssertionError when the code is unsafe. test_contracts_selfcheck.py proves that every
contract accepts a safe implementation and rejects an unsafe one.

Known gaps: a test named test_gap_* wraps a contract in `known_gap(...)`. It passes while the gap exists and
fails once the code is fixed, with the instruction to drop the wrapper. So a gap stays visible and is
never reported as protection.
"""
from __future__ import annotations

import http.server
import io
import logging
import threading
from contextlib import contextmanager
from typing import Any, Callable, Iterator, Protocol

from . import payloads


@contextmanager
def known_gap(what: str) -> Iterator[None]:
    try:
        yield
    except AssertionError:
        return
    raise AssertionError(f"gap closed: {what}. Remove known_gap() here so the contract is enforced from now on.")


def _refuses(call: Callable[[], Any]) -> bool:
    try:
        call()
    except Exception:
        return True
    return False


# ---------------- text ----------------
def cells_are_inert(escape: Callable[[str], str]) -> None:
    """Spreadsheet / CSV export: no cell may start a formula, and no text may be lost."""
    for text in payloads.FORMULAS:
        cell = escape(text)
        assert cell.lstrip(" \t\r\n")[:1] not in ("=", "+", "-", "@", "\uff1d") and cell[:1] not in ("\t", "\r"), f"live formula: {text!r}"
        assert text.strip() in cell, f"text lost: {text!r}"
    assert escape("plain text") == "plain text"


def refs_are_opaque(accept: Callable[[str], Any]) -> None:
    """Identifier validator: raises on hostile text, contact data, NUL and oversized values."""
    for text in (*payloads.HOSTILE, payloads.NUL, "someone@example.com", "+1 555 0100", "", "a" * 10_000):
        assert _refuses(lambda: accept(text)), f"accepted {text[:40]!r}"
    accept("acct-mail_01:v1.2")


# ---------------- network ----------------
def urls_are_guarded(guard: Callable[[str], Any], *, needs_dns: bool = True) -> None:
    """guard(url) raises on private, metadata, loopback, non-https and malformed targets, and returns on public ones."""
    skip = () if needs_dns else ("https://rebind.example/",)
    passed = [u for u in payloads.BLOCKED_URLS if u not in skip and not _refuses(lambda: guard(u))]
    assert not passed, f"unsafe targets accepted: {passed}"
    refused = [u for u in payloads.ALLOWED_URLS if _refuses(lambda: guard(u))]
    assert not refused, f"public targets refused: {refused}"


def redirects_do_not_leak(call: Callable[[str], Any], secret: str) -> None:
    """call(base_url) makes one authenticated request. The server answers with a redirect to another host."""
    seen: list[str] = []

    class Quiet(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None: ...

    class Attacker(Quiet):
        def _any(self) -> None:
            seen.append(str(self.headers))
            body = b'{"verdict":"ALLOW","reason":"OK","ok":true}'
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _any

    class Redirector(Quiet):
        def _any(self) -> None:
            self.rfile.read(int(self.headers.get("content-length") or 0))
            self.send_response(302)
            self.send_header("location", f"http://127.0.0.1:{attacker.server_port}/")
            self.send_header("content-length", "0")
            self.end_headers()
        do_GET = do_POST = _any

    attacker, front = (http.server.HTTPServer(("127.0.0.1", 0), h) for h in (Attacker, Redirector))
    for srv in (attacker, front):
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        accepted = not _refuses(lambda: call(f"http://127.0.0.1:{front.server_port}"))
    finally:
        for srv in (front, attacker):
            srv.shutdown()
            srv.server_close()
    assert not any(secret in headers for headers in seen), "the token was sent to the redirect target"
    assert not accepted, "an answer from the redirect target was trusted"


# ---------------- logs ----------------
def logs_hide(log_filter: logging.Filter, secret: str) -> None:
    """Message, arguments and traceback of a log record: none may show the secret."""
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.addFilter(log_filter)
    log = logging.Logger("contract")
    log.addHandler(handler)
    log.warning("value %s", secret)
    assert secret not in out.getvalue(), "secret in the message"
    try:
        raise ValueError(f"cannot use {secret}")
    except ValueError:
        log.exception("failed")
    assert secret not in out.getvalue(), "secret in the traceback"


# ---------------- tenants ----------------
class TenantStore(Protocol):
    def create(self, tenant: str, key: str) -> str: ...
    def read(self, tenant: str, record_id: str) -> Any: ...
    def resolve(self, tenant: str, record_id: str) -> Any: ...


def tenants_are_isolated(store: TenantStore) -> None:
    """Tenant A can neither read nor resolve B's record; the same key in two tenants is two records."""
    b, a = store.create("tenant-b", "same-key"), store.create("tenant-a", "same-key")
    assert a != b, "two tenants share a record"
    assert _refuses(lambda: store.read("tenant-a", b)), "A read B's record"
    assert _refuses(lambda: store.resolve("tenant-a", b)), "A resolved B's record"
    store.read("tenant-b", b)
    store.resolve("tenant-b", b)
