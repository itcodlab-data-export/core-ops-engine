"""Cluster and channel errors. Every one of them means: stop, no outbound side effect."""
from __future__ import annotations

import re

from ..errors import CoreOSError

_SAFE = re.compile(r"[^A-Za-z0-9_.:;,()/\[\] =<>-]")


def sanitize(text: str, limit: int = 200) -> str:
    """Diagnostics carry file names, key paths and rule names only, never values."""
    return _SAFE.sub("?", str(text))[:limit]


class YamlLiteError(CoreOSError):
    """A channel YAML file is outside the supported, strict subset."""

    def __init__(self, line: int, problem: str) -> None:
        super().__init__(f"line {line}: {sanitize(problem)}")
        self.line = line


class ChannelUnavailableError(CoreOSError):
    """The channel cannot be used right now (fail closed)."""

    def __init__(self, channel: str, reason: str) -> None:
        self.channel = sanitize(channel, 64)
        self.reason = sanitize(reason)
        super().__init__(f"channel {self.channel}: {self.reason}")


class ChannelContractFrozenError(ChannelUnavailableError):
    """A channel's 3-YAML contract failed validation: the channel is frozen until a person fixes it."""


class ChannelDisabledError(ChannelUnavailableError):
    """The channel contract is valid but switched off (enabled: false)."""


class TaskRejected(CoreOSError):
    """The Worker Brain refused a task before running it."""


class IntakeRejected(CoreOSError):
    """The Research Manager refused a request at intake."""


class DevMemoryError(CoreOSError):
    """A DEV M ledger row failed validation and was not written."""
