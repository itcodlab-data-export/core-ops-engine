"""Bounded retry policy (CORE-017).

Retries only transient failures: HTTP 502 / 503 / 504 and transport timeouts or
network errors. 401 / 403 / 429 are never retried: they go straight to the
circuit breaker as AuthError / RateLimitError.
"""
from __future__ import annotations

from dataclasses import dataclass

RETRYABLE_STATUS = frozenset({502, 503, 504})
NEVER_RETRY_STATUS = frozenset({401, 403, 429})
MAX_ATTEMPTS_CEILING = 5


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay_s: float = 0.5
    factor: float = 2.0
    max_delay_s: float = 8.0

    def __post_init__(self) -> None:
        if not 1 <= self.max_attempts <= MAX_ATTEMPTS_CEILING:
            raise ValueError(f"max_attempts must be 1..{MAX_ATTEMPTS_CEILING}")
        if self.base_delay_s < 0 or self.factor < 1 or self.max_delay_s < self.base_delay_s:
            raise ValueError("invalid backoff parameters")

    def should_retry_status(self, status: int) -> bool:
        return status in RETRYABLE_STATUS and status not in NEVER_RETRY_STATUS

    def delay_s(self, attempt: int) -> float:
        """Delay before the next attempt, after `attempt` (1-based) failed."""
        return min(self.max_delay_s, self.base_delay_s * self.factor ** (attempt - 1))
