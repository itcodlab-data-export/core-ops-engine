"""CORE-019: 7-trigger human-in-the-loop (HITL) approval and recovery gate.

A gated action stops, opens a review ticket and waits for a human. Nothing here sends
anything outbound: approval only hands control back to the caller, which still goes
through UPE. Abort and the 15 minute auto-abort release every lock the action held.
"""
from core_os.hitl.audit import AuditEvent, AuditLog
from core_os.hitl.bind import validate_review_bind
from core_os.hitl.errors import (HitlError, InvalidReviewToken, InvalidTransitionError,
                                 PublicBindForbiddenError, TicketExpiredError, UnknownTicketError)
from core_os.hitl.gate import HitlGate
from core_os.hitl.models import TERMINAL_STATES, HitlTicket, TicketState
from core_os.hitl.tokens import ReviewTokenIssuer
from core_os.hitl.triggers import HitlTrigger

__all__ = [
    "AuditEvent", "AuditLog", "HitlError", "HitlGate", "HitlTicket", "HitlTrigger", "InvalidReviewToken",
    "InvalidTransitionError", "PublicBindForbiddenError", "ReviewTokenIssuer", "TERMINAL_STATES",
    "TicketExpiredError", "TicketState", "UnknownTicketError", "validate_review_bind",
]
