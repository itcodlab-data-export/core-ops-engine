"""Human-review-only standby swap gate.

A degraded cold domain can only produce a review ticket. Nothing here rotates domains, touches a live
mailbox or moves sending volume; an approved ticket is carried out by an operator, by hand, after the
cause of the problem is fixed.
"""
from .approval_queue import ApprovalQueue, SwapRequestRejected, SwapTicket, build_ticket
from .audit_ledger import AuditLedger, LedgerError

__all__ = ["ApprovalQueue", "SwapRequestRejected", "SwapTicket", "build_ticket", "AuditLedger", "LedgerError"]
