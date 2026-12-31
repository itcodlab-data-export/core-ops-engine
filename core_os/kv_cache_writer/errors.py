"""Errors of the cache writer. Messages carry codes and positions, never a payload value."""
from __future__ import annotations

from ..errors import CoreOSError


class SnapshotError(CoreOSError):
    """The snapshot is malformed. `code` is machine-readable."""

    def __init__(self, code: str, where: str = "") -> None:
        super().__init__(f"{code} at {where}" if where else code)
        self.code = code


class SensitiveDataError(CoreOSError):
    """The scrubber blocked the write. `findings` hold rule and position only."""

    def __init__(self, findings: tuple) -> None:
        super().__init__("blocked: " + "; ".join(str(f) for f in findings[:5]))
        self.findings = findings


class ManifestError(CoreOSError):
    """A refresh manifest is not authentic, not current, or not well formed."""
