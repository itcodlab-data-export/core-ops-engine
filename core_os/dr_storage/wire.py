"""HTTP seam. Everything here builds and checks requests; one injected function does the network call.

Gate rule R12 allows no network import in core_os except the reviewed IMPORT_EXCEPTIONS, so the real client
lives in its own file, stdlib_http.py, and is loaded by load_http().
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping

from .errors import StorageConfigError, StorageError, StorageHttpError

TIMEOUT_S = 15.0
_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    body: bytes = field(default=b"", repr=False)

    def __repr__(self) -> str:  # a topic URL or signed URL is itself a secret
        return f"Request({self.method}, [REDACTED])"


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = field(default=b"", repr=False)
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers.items() if k.lower() == name.lower()), None)


HttpCall = Callable[[Request, float], Response]


def encode(text: str, safe: str = "") -> str:
    """RFC 3986 percent-encoding, as AWS SigV4 needs it."""
    keep = _UNRESERVED | set(safe.encode())
    return "".join(chr(b) if b in keep else f"%{b:02X}" for b in text.encode())


def require(env: Mapping[str, str], *names: str) -> list[str]:
    missing = [n for n in names if not env.get(n)]
    if missing:
        raise StorageConfigError("not configured: " + ", ".join(missing))
    return [env[n] for n in names]


def call(http: HttpCall, service: str, request: Request, ok: tuple[int, ...] = (200,)) -> Response:
    """One attempt, 15 s limit. Any transport problem or unexpected status is an error."""
    try:
        response = http(request, TIMEOUT_S)
    except Exception as exc:
        raise StorageError(f"{service} unreachable ({type(exc).__name__})") from None
    if response.status not in ok:
        raise StorageHttpError(service, response.status)
    return response


def load_http() -> HttpCall:
    """The reviewed network client, once it has been activated."""
    try:
        from .stdlib_http import http_call
    except ModuleNotFoundError:
        raise StorageConfigError("network client not activated (core_os/dr_storage/stdlib_http.py missing)") from None
    return http_call
