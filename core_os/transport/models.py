"""Request / response models and the injectable Transport interface (CORE-017).

core_os never imports a network library (gate R12). The real wire adapter is a
Transport implementation injected from outside; tests inject fakes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from .egress import EgressConfig

DEFAULT_TIMEOUT_S = 15.0
MAX_TIMEOUT_S = 15.0


@dataclass(frozen=True)
class HTTPRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None


@dataclass(frozen=True)
class HTTPResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return None


class Transport(Protocol):
    """One wire round trip. Raise TransportTimeout / TransportNetworkError on failure."""

    def perform(self, request: HTTPRequest, *, timeout_s: float, egress: EgressConfig) -> HTTPResponse: ...


def check_timeout(timeout_s: float) -> float:
    if not 0 < timeout_s <= MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_S}] seconds")
    return float(timeout_s)
