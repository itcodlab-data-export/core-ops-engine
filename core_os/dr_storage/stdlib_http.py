"""Real network client for core_os.dr_storage.wire.

Gate R12 allows no network import in core_os except the reviewed files listed in IMPORT_EXCEPTIONS
(tools/check_pr_rules.py); this is one of them.
"""
from __future__ import annotations

import urllib.error
import urllib.request

from core_os.dr_storage.wire import Request, Response


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # following one would forward the Authorization header
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_call(request: Request, timeout_s: float) -> Response:
    raw = urllib.request.Request(request.url, data=request.body or None, method=request.method,
                                 headers=dict(request.headers))
    try:
        with _OPENER.open(raw, timeout=timeout_s) as answer:
            return Response(answer.status, answer.read(), dict(answer.headers))
    except urllib.error.HTTPError as exc:
        with exc:
            return Response(exc.code, b"", dict(exc.headers))
