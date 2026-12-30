"""Control plane errors. Each has a fixed status and code; details never carry internals."""
from __future__ import annotations

import logging
from typing import Callable, TypeVar

log = logging.getLogger("core_os.api")
T = TypeVar("T")


class ControlError(Exception):
    status = 503
    code = "SERVICE_UNAVAILABLE"

    def __init__(self, code: str | None = None) -> None:
        self.code = code or type(self).code
        super().__init__(self.code)


class ServiceUnavailable(ControlError):
    """A port is missing, failed, or answered something that does not fit the contract."""


class Unauthenticated(ControlError):
    status, code = 401, "UNAUTHENTICATED"


class Forbidden(ControlError):
    status, code = 403, "FORBIDDEN"


class NotFound(ControlError):
    status, code = 404, "NOT_FOUND"


class Conflict(ControlError):
    status, code = 409, "CONFLICT"


class Expired(ControlError):
    status, code = 410, "EXPIRED"


def need(port: T | None) -> T:
    """An unplugged port fails closed instead of answering with made-up data."""
    if port is None:
        raise ServiceUnavailable("SERVICE_NOT_CONFIGURED")
    return port


def guarded(call: Callable[..., T], *args: object, **kwargs: object) -> T:
    """Run a port call. Control errors pass through; anything else is a 503 with no detail."""
    try:
        return call(*args, **kwargs)
    except ControlError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed on every port failure
        log.error("control port failed: %s", type(exc).__name__)
        raise ServiceUnavailable() from None
