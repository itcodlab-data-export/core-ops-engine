"""C3-safe synthetic fixtures and a cross-contract parity verifier.

Identities are built at run time under RFC 2606 reserved names, so no address literal ever lands
in the source and the public-repo hygiene gate stays at 0 violations.
"""
from .parity_verifier import ParityReport, verify_parity
from .synthetic_factory import SyntheticFactory, is_reserved

__all__ = ["ParityReport", "verify_parity", "SyntheticFactory", "is_reserved"]
