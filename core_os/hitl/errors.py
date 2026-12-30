"""HITL gate errors. Every one means: the gated action stays held, no outbound side effect."""
from core_os.errors import CoreOSError


class HitlError(CoreOSError):
    """Base class for the HITL gate."""


class PublicBindForbiddenError(HitlError):
    """The review endpoint would listen outside loopback / the Tailscale CGNAT range."""


class InvalidReviewToken(HitlError):
    """Review token is wrong, expired, already used or belongs to another ticket."""


class InvalidTransitionError(HitlError):
    """The ticket state machine does not allow this move."""


class TicketExpiredError(HitlError):
    """The ticket passed its 15 minute hard TTL and was auto-aborted."""


class UnknownTicketError(HitlError):
    """No ticket with this id."""
