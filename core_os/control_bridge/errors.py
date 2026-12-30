"""Bridge errors. Each has a fixed HTTP status and code, the same ones the control plane API uses.

Messages are codes only: no values, no contact data, no driver text.
"""
from __future__ import annotations

from ..errors import CoreOSError


class BridgeError(CoreOSError):
    status = 503
    code = "SERVICE_UNAVAILABLE"

    def __init__(self, code: str | None = None) -> None:
        self.code = code or type(self).code
        super().__init__(self.code)


class NotConnected(BridgeError):
    """The service behind this action is not wired. Nothing was changed."""
    code = "SERVICE_NOT_CONFIGURED"


class Unauthenticated(BridgeError):
    status, code = 401, "UNAUTHENTICATED"


class Forbidden(BridgeError):
    status, code = 403, "FORBIDDEN"


class NotFound(BridgeError):
    status, code = 404, "NOT_FOUND"


class Conflict(BridgeError):
    status, code = 409, "CONFLICT"


class Expired(BridgeError):
    status, code = 410, "EXPIRED"


class InvalidInput(BridgeError):
    status, code = 422, "VALIDATION_ERROR"


class PublicBindForbiddenError(BridgeError):
    """A review link would point outside loopback and the Tailscale range."""
    code = "PUBLIC_BIND_FORBIDDEN"
