"""Real network client for core_os.dr_storage.wire.

Gate R12 allows no network import in core_os except the reviewed files listed in IMPORT_EXCEPTIONS
(tools/check_pr_rules.py); this is one of them.
Hardened (C1 network fixes): proxy variables from the environment are ignored, only https is spoken
to a public host (plain http only to 127.0.0.1 when a local test opts in), a header with CR, LF or NUL is
refused, redirects are never followed, and an answer over
MAX_ANSWER_BYTES is refused instead of being read into memory.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.request

from core_os.dr_storage.wire import Request, Response
from core_os.transport.target_guard import OutboundTargetError, check_headers, origin_of

MAX_ANSWER_BYTES = 256 * 1024 * 1024   # one backup object; anything larger is refused
ALLOW_LOOPBACK_HTTP = False             # local tests only: plain http to 127.0.0.1
_LOOPBACK = re.compile(r"http:[/]{2}127\.0\.0\.1:\d{1,5}(?:/[\x21-\x7e]*)?")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # following one would forward the Authorization header
        return None


# ProxyHandler({}): an HTTPS_PROXY / HTTP_PROXY on the machine would otherwise see the credentials.
_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def _check(request: Request) -> None:
    """Same target and header rules as ManagedHTTPClient. The error never repeats the URL or a header value."""
    try:
        check_headers(request.method, request.headers)
        if not (ALLOW_LOOPBACK_HTTP and _LOOPBACK.fullmatch(request.url)):
            origin_of(request.url)
    except OutboundTargetError:
        raise ValueError("storage endpoint must use https to a public host, with plain headers") from None


def _read(answer) -> bytes:
    raw = answer.read(MAX_ANSWER_BYTES + 1)
    if len(raw) > MAX_ANSWER_BYTES:
        raise ValueError("storage answer too large")
    return raw


def http_call(request: Request, timeout_s: float) -> Response:
    _check(request)
    raw = urllib.request.Request(request.url, data=request.body or None, method=request.method,
                                 headers=dict(request.headers))
    try:
        with _OPENER.open(raw, timeout=timeout_s) as answer:
            return Response(answer.status, _read(answer), dict(answer.headers))
    except urllib.error.HTTPError as exc:
        with exc:
            return Response(exc.code, b"", dict(exc.headers))
