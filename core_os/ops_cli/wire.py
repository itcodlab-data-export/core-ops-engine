"""How the CLI reaches the control plane API.

Gate R12 (tools/check_pr_rules.py) allows no network import inside core_os, so the real HTTP client is a
separate module, http_wire.py, listed as a reviewed R12 exception. If it is missing, the API commands stop
with TRANSPORT_NOT_INSTALLED and nothing is sent.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from ..errors import CoreOSError
from ..transport.target_guard import OutboundTargetError, origin_of

URL_ENV, TOKEN_ENV = "CONTROL_API_URL", "CONTROL_API_TOKEN"
PRIVATE_ENV = "CONTROL_API_ALLOW_PRIVATE"  # "1" = this machine or the operator's own VPN may be the target
PREFIX = "/api/v1/control"
_URL = re.compile(r"(https?)://([A-Za-z0-9.\-]+)(?::(\d{1,5}))?/?")
_TOKEN = re.compile(r"[\x21-\x7e]{32,512}")
_CODE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")


class CliError(CoreOSError):
    """Carries a fixed code only. Never a token, URL or server text."""

    def __init__(self, code: str, exit_code: int = 1) -> None:
        super().__init__(code)
        self.code, self.exit_code = code, exit_code


class Wire(Protocol):
    def request(self, method: str, path: str, body: Mapping[str, Any] | None) -> tuple[int, Any]:
        """One round trip: (HTTP status, decoded JSON or None). Raises on any connection failure."""


@dataclass(frozen=True)
class Target:
    url: str
    token: str
    allow_private: bool = False

    def __repr__(self) -> str:
        return "Target([REDACTED])"


def _private(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10")


def check_url(url: str, allow_private: bool) -> None:
    """https to a public host. With the opt-in also this machine or 100.64.0.0/10, over http or https."""
    match = _URL.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        raise CliError("CONTROL_API_URL_INVALID", 3)
    if _private(match.group(2)):
        if not allow_private:
            raise CliError("CONTROL_API_URL_PRIVATE", 3)
        return
    if match.group(1) == "http":
        raise CliError("CONTROL_API_URL_NOT_HTTPS", 3)
    try:
        origin_of(url)
    except OutboundTargetError:
        raise CliError("CONTROL_API_URL_NOT_PUBLIC", 3) from None


def target_from_env(env: Mapping[str, str]) -> Target:
    """All values come from the environment only."""
    url, token = env.get(URL_ENV, "").strip(), env.get(TOKEN_ENV, "")
    allow_private = env.get(PRIVATE_ENV) == "1"
    if not url:
        raise CliError("CONTROL_API_URL_MISSING", 3)
    check_url(url, allow_private)
    if not _TOKEN.fullmatch(token):
        raise CliError("CONTROL_API_TOKEN_MISSING" if not token else "CONTROL_API_TOKEN_INVALID", 3)
    return Target(url.rstrip("/"), token, allow_private)


def default_wire(target: Target) -> Wire:
    try:
        from .http_wire import HttpWire
    except ImportError:
        raise CliError("TRANSPORT_NOT_INSTALLED", 3) from None
    return HttpWire(target.url, target.token, allow_private=target.allow_private)


def call(wire: Wire, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
    """The decoded answer of a 2xx, else CliError with the API's own code."""
    try:
        status, data = wire.request(method, PREFIX + path, body)
    except CliError:
        raise
    except Exception:  # noqa: BLE001 - driver text can hold the URL or the token
        raise CliError("API_UNREACHABLE" if method == "GET" else "OUTCOME_UNKNOWN_CHECK_BEFORE_RETRY") from None
    if 200 <= status < 300 and isinstance(data, dict):
        return data
    error = data.get("error") if isinstance(data, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    if isinstance(code, str) and _CODE.fullmatch(code):
        raise CliError(code)
    raise CliError("API_ANSWER_INVALID" if 200 <= status < 300 else f"HTTP_{status}")
