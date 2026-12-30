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

URL_ENV, TOKEN_ENV = "CONTROL_API_URL", "CONTROL_API_TOKEN"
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


def target_from_env(env: Mapping[str, str]) -> Target:
    """Both values come from the environment only. Plain http is accepted on this machine or over Tailscale."""
    url, token = env.get(URL_ENV, "").strip(), env.get(TOKEN_ENV, "")
    match = _URL.fullmatch(url)
    if match is None:
        raise CliError("CONTROL_API_URL_MISSING" if not url else "CONTROL_API_URL_INVALID", 3)
    if match.group(1) == "http" and not _private(match.group(2)):
        raise CliError("CONTROL_API_URL_NOT_HTTPS", 3)
    if not _TOKEN.fullmatch(token):
        raise CliError("CONTROL_API_TOKEN_MISSING" if not token else "CONTROL_API_TOKEN_INVALID", 3)
    return Target(url.rstrip("/"), token)


def default_wire(target: Target) -> Wire:
    try:
        from .http_wire import HttpWire
    except ImportError:
        raise CliError("TRANSPORT_NOT_INSTALLED", 3) from None
    return HttpWire(target.url, target.token)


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
