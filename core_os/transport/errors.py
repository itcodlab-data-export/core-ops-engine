"""Transport error types (CORE-017). Every error here means: no silent fallback."""
from __future__ import annotations

from ..errors import CoreOSError


class TransportError(CoreOSError):
    """Base class for managed HTTP transport errors."""


class EgressConfigError(TransportError):
    """Egress config missing or invalid. Fail closed: no unconfigured direct fallback."""


class AuthError(TransportError):
    """Provider answered 401 / 403. Never retried; hand to the circuit breaker."""

    def __init__(self, status: int) -> None:
        super().__init__(f"auth refused by provider (HTTP {status})")
        self.status = status


class RateLimitError(TransportError):
    """Provider answered 429. Never retried; hand to the circuit breaker."""

    def __init__(self, retry_after_s: float | None) -> None:
        super().__init__("rate limited by provider (HTTP 429)")
        self.status = 429
        self.retry_after_s = retry_after_s


class TransportTimeout(TransportError):
    """Raised by a Transport when the request hit its timeout (transient)."""


class TransportNetworkError(TransportError):
    """Raised by a Transport on a connection-level failure (transient)."""


class UpstreamUnavailableError(TransportError):
    """Transient failures (502/503/504/timeout/network) outlived the bounded retry budget."""

    def __init__(self, attempts: int, last: str) -> None:
        super().__init__(f"upstream unavailable after {attempts} attempts (last: {last})")
        self.attempts = attempts
        self.last = last
