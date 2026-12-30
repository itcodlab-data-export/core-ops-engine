"""The real HTTP client of the operator CLI.

Gate R12 forbids network imports in core_os; this file is one of the reviewed exceptions listed in
IMPORT_EXCEPTIONS (tools/check_pr_rules.py). core_os/ops_cli/wire.py loads it for the API commands.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Mapping

TIMEOUT_S = 15.0
MAX_BYTES = 4 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect could carry the token to another host


class HttpWire:
    def __init__(self, url: str, token: str) -> None:
        self._url, self._token = url, token
        self._open = urllib.request.build_opener(_NoRedirect()).open

    def __repr__(self) -> str:
        return "HttpWire([REDACTED])"

    def request(self, method: str, path: str, body: Mapping[str, Any] | None) -> tuple[int, Any]:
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
        if len(raw) > MAX_BYTES:
            raise ValueError("answer too large")
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, None
