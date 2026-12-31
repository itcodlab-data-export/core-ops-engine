"""The one answer shape of every feed. No data without a source, no source without a reason."""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable

NOT_CONNECTED, SOURCE_FAILED, SOURCE_DATA_INVALID = "NOT_CONNECTED", "SOURCE_FAILED", "SOURCE_DATA_INVALID"
log = logging.getLogger("core_os.extended_telemetry")


def connected(data: Any, at: datetime) -> dict[str, Any]:
    return {"connected": True, "code": None, "generated_at": at, "data": data}


def not_connected(at: datetime, code: str = NOT_CONNECTED) -> dict[str, Any]:
    return {"connected": False, "code": code, "generated_at": at, "data": None}


def feed(source: Callable[[], Any] | None, build: Callable[[Any], Any], at: datetime) -> dict[str, Any]:
    """Read, then build. A missing source, a failing source and unusable rows are three different codes."""
    if source is None:
        return not_connected(at)
    try:
        rows = source()
    except Exception as exc:  # noqa: BLE001 - driver text may hold a DSN or row values: keep the class name only
        log.warning("feed source failed: %s", type(exc).__name__)
        return not_connected(at, SOURCE_FAILED)
    try:
        return connected(build(rows), at)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        log.warning("feed rows unusable: %s", type(exc).__name__)
        return not_connected(at, SOURCE_DATA_INVALID)
