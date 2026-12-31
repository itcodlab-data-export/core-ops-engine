"""Fail-closed error types for the hardening gates. Each one means: stop, no side effect.
Messages carry names and codes only, never payload values."""
from __future__ import annotations

from ..errors import CoreOSError


class HardeningError(CoreOSError):
    """Base class."""


class PayloadRejected(HardeningError):
    """Malformed, empty or out-of-schema input. `field` and `rule` only."""

    def __init__(self, field: str, rule: str) -> None:
        super().__init__(f"payload rejected: {field}: {rule}")
        self.field, self.rule = field, rule


class QuarantineFull(HardeningError):
    """The DLQ is at capacity: refuse new work instead of dropping failures."""
