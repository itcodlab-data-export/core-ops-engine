"""CORE-021 CD-01..CD-10: fail-closed email deliverability validator (pure Python).

DNS answers come from an injected Resolver; this package never opens a socket.
A domain may graduate to ACTIVE sending only when every check passes.
"""
from .profile import DomainProfile, Resolver
from .registry import REGISTRY, CheckResult, Report, graduation_allowed, run_all

__all__ = ["DomainProfile", "Resolver", "REGISTRY", "CheckResult", "Report", "graduation_allowed", "run_all"]
