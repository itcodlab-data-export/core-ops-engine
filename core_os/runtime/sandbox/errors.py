"""Sandbox error types. Every one of them means: stop, no side effect, workspace wiped."""
from __future__ import annotations

from ...errors import CoreOSError


class SandboxError(CoreOSError):
    """Base class for runtime sandbox failures."""


class EnvironmentValidationError(SandboxError):
    """The runtime environment failed a check (timezone, TLS, isolation, redaction).

    `failures` lists check names only, never values.
    """

    def __init__(self, failures: list[str]) -> None:
        super().__init__("runtime environment rejected: " + ", ".join(failures))
        self.failures = list(failures)


class SandboxWipeError(SandboxError):
    """The ephemeral workspace could not be removed. Treat the host as dirty."""
