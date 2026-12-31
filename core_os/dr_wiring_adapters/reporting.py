"""Health digest and drill manifest, built by the policy modules and delivered by injected functions."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .hooks import NOT_CONNECTED, Hooks, NotConnectedError
from .storage_policy import StorageStatus

Publish = Callable[[str, str, str, int], bool]  # heartbeat.ntfy_router.NtfyRouter.publish


@dataclass(frozen=True)
class DigestOutcome:
    status: str  # "sent", "held" (cooldown), "failed" or "not_connected"
    line: str | None


def deliver_digest(hooks: Hooks, metrics: Mapping[str, Any], publish: Publish | None) -> DigestOutcome:
    """The line is built and checked first, so text with anything but numbers never reaches the network."""
    try:
        builder = hooks.need("digest_builder")
    except NotConnectedError:
        return DigestOutcome(NOT_CONNECTED, None)
    line = builder.assert_numeric_line(builder.build(builder.Metrics(**metrics)))
    if publish is None:
        return DigestOutcome(NOT_CONNECTED, line)
    try:
        sent = publish("daily-digest", "Core OS daily digest", line, 2 if line.startswith("OK") else 4)
    except Exception:
        return DigestOutcome("failed", line)
    return DigestOutcome("sent" if sent is True else "held", line)


def drill_manifest(hooks: Hooks, drills: Mapping[str, Mapping[str, Any]], status: StorageStatus) -> bytes:
    """One reproducible manifest over the drill results and the storage status they were taken under."""
    if not drills:
        raise NotConnectedError("no drill result to index")
    builder = hooks.need("manifest_builder")
    files = {f"drills/{name}.json": builder.drill_output(result) for name, result in drills.items()}
    files["storage_status.json"] = builder.canonical(status.to_dict())
    return builder.build(files)
