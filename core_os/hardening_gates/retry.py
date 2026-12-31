"""Bounded exponential backoff with full jitter, and a retry runner that knows what it must
never retry.

delay(n) = uniform(0, min(cap, base * 2**n)) with an injected RNG (deterministic in tests).
Never retried, whatever the policy says: a superseded fencing token, a refused blind retry,
a duplicate dispatch, an EAC fail-closed answer, copy blocked by the linter, and every
HardeningError (bad payload, full DLQ). Those are decisions, not glitches.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable, TypeVar

from ..errors import BlindRetryRefused, DuplicateDispatchError, EACUnavailable, StaleWorkerError
from ..spam_linter.violations import LintBlocked
from .errors import HardeningError

T = TypeVar("T")
NEVER_RETRY: tuple[type[BaseException], ...] = (StaleWorkerError, BlindRetryRefused, DuplicateDispatchError,
                                                EACUnavailable, HardeningError, LintBlocked)
MAX_ATTEMPTS_CEILING = 10


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_s: float = 0.5
    cap_s: float = 30.0
    retry_on: tuple[type[BaseException], ...] = (TimeoutError, ConnectionError)

    def __post_init__(self) -> None:
        if not 1 <= self.max_attempts <= MAX_ATTEMPTS_CEILING:
            raise ValueError(f"max_attempts must be 1..{MAX_ATTEMPTS_CEILING}")
        if not 0 < self.base_s <= self.cap_s <= 300:
            raise ValueError("need 0 < base_s <= cap_s <= 300")


@dataclass(frozen=True)
class RetryOutcome:
    value: object
    attempts: int
    slept: tuple[float, ...]


def backoff_delay(attempt: int, policy: RetryPolicy, rng: random.Random) -> float:
    ceiling = min(policy.cap_s, policy.base_s * (2 ** max(0, attempt)))
    return rng.uniform(0.0, ceiling)


def retry_call(fn: Callable[[], T], policy: RetryPolicy, *, sleep: Callable[[float], None],
               rng: random.Random) -> RetryOutcome:
    slept: list[float] = []
    for attempt in range(policy.max_attempts):
        try:
            return RetryOutcome(fn(), attempt + 1, tuple(slept))
        except NEVER_RETRY:
            raise
        except policy.retry_on:
            if attempt + 1 >= policy.max_attempts:
                raise
            d = backoff_delay(attempt, policy, rng)
            slept.append(d)
            sleep(d)
    raise AssertionError("unreachable")  # pragma: no cover
