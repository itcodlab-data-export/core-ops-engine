"""Calls an ASGI app in this process, without a network, to see how it answers a request."""
from __future__ import annotations

import asyncio
import json
from typing import Any, Mapping


async def _call(app: Any, method: str, path: str, token: str | None, body: Mapping[str, Any] | None) -> int:
    raw = b"" if body is None else json.dumps(body).encode()
    headers = [(b"host", b"doctor.invalid"), (b"content-type", b"application/json"),
               (b"content-length", str(len(raw)).encode())]
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": headers,
             "client": ("127.0.0.1", 1), "server": ("doctor.invalid", 80), "state": {}}
    inbox: list[dict[str, Any]] = [{"type": "http.request", "body": raw, "more_body": False}]
    status: list[int] = []

    async def receive() -> dict[str, Any]:
        return inbox.pop(0) if inbox else {"type": "http.disconnect"}

    async def collect(message: Mapping[str, Any]) -> None:
        if message["type"] == "http.response.start":
            status.append(message["status"])

    await app(scope, receive, collect)
    return status[0]


def status_of(app: Any, method: str, path: str, token: str | None, body: Mapping[str, Any] | None = None) -> int:
    return asyncio.run(asyncio.wait_for(_call(app, method, path, token, body), timeout=30))
