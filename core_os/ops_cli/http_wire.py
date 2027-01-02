"""The real HTTP client of the operator CLI.

Gate R12 forbids network imports in core_os; this file is one of the reviewed exceptions listed in
IMPORT_EXCEPTIONS (tools/check_pr_rules.py). core_os/ops_cli/wire.py loads it for the API commands.
Hardened (PR #17 proxy-token leak): proxy variables are ignored (no trust_env), redirects are never followed,
the target must pass the CLI's own URL rule again here, and transport errors never carry the URL or the token.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Mapping

TIMEOUT_S = 15.0
MAX_BYTES = 4 * 1024 * 1024
_PATH = re.compile(r"/(?!/)[\x21-\x7e]*")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect could carry the token to another host


class WireError(Exception):
    """The control API could not be reached. The message names only the error type."""


class HttpWire:
    def __init__(self, url: str, token: str, *, allow_private: bool = False) -> None:
        from .wire import check_url  # same URL rule as the CLI
        check_url(url, allow_private)
        self._url, self._token = url.rstrip("/"), token
        # ProxyHandler({}) = trust_env off: an HTTP(S)_PROXY on the machine never sees the bearer token.
        self._open = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({})).open

    def __repr__(self) -> str:
        return "HttpWire([REDACTED])"

    def request(self, method: str, path: str, body: Mapping[str, Any] | None) -> tuple[int, Any]:
        if not isinstance(path, str) or not _PATH.fullmatch(path):
            raise WireError("request path refused")  # "@other.host/" would move the token to another host
        headers = {"Accept": "application/json", "Authorization": f"Bearer {self._token}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        call = urllib.request.Request(self._url + path, method=method, headers=headers,
                                      data=None if body is None else json.dumps(body).encode())
        try:
            with self._open(call, timeout=TIMEOUT_S) as reply:
                status, raw = reply.status, reply.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as reply:
            with reply:
                status, raw = reply.code, reply.read(MAX_BYTES + 1)
        except Exception as exc:  # noqa: BLE001 - driver text can hold the URL or the token
            raise WireError(f"control API unreachable ({type(exc).__name__})") from None
        if len(raw) > MAX_BYTES:
            raise ValueError("answer too large")
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, None

