"""The decision: may this job be sent right now? A pure function. Only a proven "no obstacle" is a yes.

Every fact has three values: True, False and None for "could not be read". None always blocks.
"""
from __future__ import annotations

from dataclasses import dataclass

EVIDENCE = {"CONFIRM": "SENT", "SAFE_ABORT": "NOT_SENT"}


@dataclass(frozen=True)
class PauseFacts:
    """What is known about one job at one moment. The defaults block."""
    job_known: bool = False
    tenant_known: bool = False
    kill_switch: bool | None = None
    channel_paused: bool | None = None
    evidence_conflict: bool | None = None  # a settled job of this account contradicts the provider's latest check
    state_version: str = "none"            # changes whenever the switch or the pause changes


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    code: str


def _block(code: str) -> GateDecision:
    return GateDecision(False, code)


def evaluate(facts: PauseFacts | None) -> GateDecision:
    """The first obstacle wins; the order goes from system-wide to account-level."""
    if not isinstance(facts, PauseFacts):
        return _block("PAUSE_STATE_UNAVAILABLE")
    if facts.kill_switch is not False:
        return _block("KILL_SWITCH_ON" if facts.kill_switch is True else "KILL_SWITCH_UNKNOWN")
    if facts.job_known is not True:
        return _block("JOB_UNKNOWN")
    if facts.tenant_known is not True:  # pauses are stored per tenant, so without one nobody can say
        return _block("TENANT_UNKNOWN")
    if facts.channel_paused is not False:
        return _block("CHANNEL_PAUSED" if facts.channel_paused is True else "CHANNEL_STATE_UNKNOWN")
    if facts.evidence_conflict is not False:
        return _block("RECONCILIATION_MISMATCH" if facts.evidence_conflict is True else "RECONCILIATION_UNKNOWN")
    return GateDecision(True, "PAUSE_GATE_CLEAR")


def reconciliation_allowed(action: str, provider_check: str | None) -> GateDecision:
    """CONFIRM needs SENT and SAFE_ABORT needs NOT_SENT. Everything else is refused."""
    if action not in EVIDENCE:
        return _block("ACTION_INVALID")
    if provider_check not in ("SENT", "NOT_SENT"):
        return _block("PROVIDER_CHECK_REQUIRED")
    return GateDecision(True, "EVIDENCE_AGREES") if provider_check == EVIDENCE[action] else _block("PROVIDER_CHECK_DISAGREES")
