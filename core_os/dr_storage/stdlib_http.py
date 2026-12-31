"""Real network client for core_os.dr_storage.wire.

Gate R12 allows no network import in core_os except the reviewed files listed in IMPORT_EXCEPTIONS
(tools/check_pr_rules.py); this is one of them.
Hardened (C1 network fixes): proxy variables from the environment are ignored, only https is spoken
(plain http only to 127.0.0.1 when a local test opts in), redirects are never followed, and an answer over
MAX_ANSWER_BYTES is refused instead of being read into memory.
"""
from __future__ import annotations

import urllib.error
import urllib.request

from core_os.dr_storage.wire import Request, Response

MAX_ANSWER_BYTES = 256 * 1024 * 1024   # one backup object; anything larger is refused
ALLOW_LOOPBACK_HTTP = False             # local tests only: plain http to 127.0.0.1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # following one would forward the Authorization header
        return None


# ProxyHandler({}): an HTTPS_PROXY / HTTP_PROXY on the machine would otherwise see the credentials.
_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def _check_url(url: str) -> None:
    if url.startswith("https://"):
        return
    if ALLOW_LOOPBACK_HTTP and url.startswith("http://127.0.0.1:"):
        return
    raise ValueError("storage endpoint must use https")


def _read(answer) -> bytes:
    raw = answer.read(MAX_ANSWER_BYTES + 1)
    if len(raw) > MAX_ANSWER_BYTES:
        raise ValueError("storage answer too large")
    return raw


def http_call(request: Request, timeout_s: float) -> Response:
    _check_url(request.url)
    raw = urllib.request.Request(request.url, data=request.body or None, method=request.method,
                                 headers=dict(request.headers))
    try:
        with _OPENER.open(raw, timeout=timeout_s) as answer:
            return Response(answer.status, _read(answer), dict(answer.headers))
    except urllib.error.HTTPError as exc:
        with exc:
            return Response(exc.code, b"", dict(exc.headers))
