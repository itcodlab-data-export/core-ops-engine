"""X15 mail and official-API reconciliation of UNKNOWN / RECONCILIATION_REQUIRED dispatches.

Reconcilers only read (Sent folder, provider outbox) and return a signed ReconciliationVerdict.
They never retry a send. A verdict's provider_check (SENT / NOT_SENT / UNKNOWN) is the evidence
the control plane's CONFIRM (needs SENT) and SAFE_ABORT (needs NOT_SENT) rule asks for.
"""
from .verdict import (ABSENT, REQUIRED, SENT, ReconciliationVerdict, VerdictSigner, provider_check_port)

__all__ = ["ABSENT", "REQUIRED", "SENT", "ReconciliationVerdict", "VerdictSigner", "provider_check_port"]
