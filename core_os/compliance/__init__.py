"""Compliance package: jurisdiction engine plus DPDP / CAN-SPAM consent, erasure and suppression engines.

The jurisdiction engine used by UPE lives in `jurisdiction.py`; its public API is re-exported here, so
`from core_os import compliance; compliance.check(...)` keeps working unchanged.
"""
from __future__ import annotations

from .jurisdiction import (ALIASES, DPDP_FULL_ENFORCEMENT, LAWFUL_BASES, SUPPORTED, ComplianceResult, check,
                           normalize)

__all__ = ["ComplianceResult", "check", "normalize", "DPDP_FULL_ENFORCEMENT", "SUPPORTED", "ALIASES",
           "LAWFUL_BASES"]
