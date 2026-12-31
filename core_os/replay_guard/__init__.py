"""Cross-channel prospect cooldowns and a duplicate-dispatch replay shield.

Both run before a job reaches UPE / any provider and only ever block; they never send.
"""
from .cooldown_matrix import CooldownActiveError, CooldownMatrix, Touch
from .dedup_window import ReplayGuard, canonical_email, root_domain

__all__ = ["CooldownActiveError", "CooldownMatrix", "Touch", "ReplayGuard", "canonical_email", "root_domain"]
