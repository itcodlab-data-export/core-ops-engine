"""CORE-020 Part B, M: Core Rules / Policy loader.

Joins the pinned global safety ceilings (core_os.safety_guard) with each channel's policy.yaml.
A channel can only tighten a ceiling, never loosen it. Any doubt (frozen, unknown, disabled
channel, or a limit above the pinned value) raises a ChannelUnavailableError: callers HOLD.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from .. import safety_guard
from .channel_loader import ChannelRegistry
from .errors import ChannelContractFrozenError

GLOBAL_RULES: Mapping[str, object] = MappingProxyType({
    "fail_closed": True,
    "official_api_only": True,
    "hitl_required_for_new_accounts": True,
    "outbound_chokepoint": "core_os/upe.py",
    "api_slots": safety_guard.CEILINGS["api_slots"],
    "browser_slots": 0,  # channels are official-API only; no browser lane is configured here
})


@dataclass(frozen=True)
class ChannelLimits:
    channel: str
    lane: str
    hourly: int
    daily: int
    weekly: int


class CoreRules:
    """Read-only policy view used by WB and RM before any task runs."""

    def __init__(self, registry: ChannelRegistry) -> None:
        self._registry = registry

    @property
    def global_rules(self) -> Mapping[str, object]:
        return GLOBAL_RULES

    def require_active(self, channel: str) -> str:
        """Raise unless the channel is loaded, valid and enabled; returns its lane."""
        return self._registry.require(channel).lane

    def limits(self, channel: str) -> ChannelLimits:
        contract = self._registry.require(channel)
        lim = contract.policy["limits"]
        for period in ("hourly", "daily", "weekly"):
            pinned = safety_guard.CEILINGS[f"{contract.lane}_{period}"]
            if not 0 <= lim[period] <= pinned:
                self._registry.freeze(channel, f"policy limits.{period} above pinned ceiling")
                raise ChannelContractFrozenError(channel, f"policy limits.{period} above pinned ceiling")
        return ChannelLimits(channel, contract.lane, lim["hourly"], lim["daily"], lim["weekly"])

    def allows(self, channel: str, action: str) -> bool:
        """True only for an enabled channel whose policy lists the action."""
        return action in self._registry.require(channel).policy["allowed_actions"]

    def scopes(self, channel: str) -> frozenset[str]:
        return frozenset(self._registry.require(channel).connector["scopes"])

    def providers(self, channel: str) -> frozenset[str]:
        return frozenset(self._registry.require(channel).connector["providers"])

    def policy_digest(self, channel: str) -> str:
        """SHA-256 of the canonical policy, for audit rows (policy_decisions / dev_memory_events)."""
        policy = self._registry.require(channel).policy
        canon = json.dumps(_plain(policy), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canon.encode()).hexdigest()


def _plain(value):
    if isinstance(value, Mapping):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_plain(v) for v in value]
    return value
