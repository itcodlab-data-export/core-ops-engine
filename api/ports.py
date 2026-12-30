"""Service ports. Plug real implementations into ControlServices; an empty slot answers 503.

Rules for every implementation
- Raise api.errors.NotFound / Conflict / Expired / Forbidden for expected refusals. Any other
  exception becomes a 503 with no detail.
- A write commits the change and its audit row in ONE transaction and returns that audit row.
- Never return contact data: refs and HMACs only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Protocol

from . import schemas as s


class OverviewPort(Protocol):
    def read(self) -> s.OverviewReading: ...


class KillSwitchPort(Protocol):
    def set(self, engaged: bool, intent: s.AuditIntent) -> s.AuditRecord:
        """Store the state durably (core_os.outbox.set_kill_switch) plus the audit row."""


class SyncPushPort(Protocol):
    def push(self) -> bool:
        """Flush the outbox to EAC now. True only when EAC acknowledged."""


class GatePolicyPort(Protocol):
    def policy(self) -> s.GatePolicy: ...
    def warmup_tiers(self) -> tuple[s.WarmupTier, ...]: ...
    def cooldown_tiers(self) -> tuple[s.CooldownTier, ...]: ...


class GateStatePort(Protocol):
    def read(self) -> s.GateState: ...
    def set_paused(self, channel: str, paused: bool, intent: s.AuditIntent) -> s.AuditRecord:
        """NotFound for an unknown channel. Setting the current state again is fine."""


class ReconciliationPort(Protocol):
    def read(self, limit: int) -> s.ReconciliationResponse: ...
    def find(self, job_id: str) -> s.DispatchRecord:
        """NotFound when the job was never dispatched."""
    def provider_check(self, job_id: str, idempotency_key: str) -> s.ProviderCheck:
        """Ask the provider whether the message went out. Unsure = UNKNOWN."""
    def resolve(self, job_id: str, idempotency_key: str, state: str, intent: s.AuditIntent) -> s.AuditRecord:
        """Fenced RECONCILIATION_REQUIRED -> CONFIRMED | ABORTED. Conflict if the job moved meanwhile."""


class ApprovalsPort(Protocol):
    def tickets(self) -> tuple[s.Ticket, ...]: ...
    def act(self, ticket_id: str, action: str, review_token: str | None,
            intent: s.AuditIntent) -> s.ApprovalActionResponse:
        """Backed by core_os.hitl.HitlGate: begin_review / approve / abort."""


class ChannelsPort(Protocol):
    def read(self) -> s.ChannelState: ...
    def start_onboarding(self, channel: str, account_ref: str, intent: s.AuditIntent) -> s.OnboardingResponse:
        """Idempotent: the same channel + account while one is open returns the same onboarding."""


class OpsPort(Protocol):
    def read(self) -> s.OpsResponse: ...


def _core_policy() -> GatePolicyPort:
    from .policy import CoreGatePolicy
    return CoreGatePolicy()


@dataclass(frozen=True)
class ControlServices:
    overview: OverviewPort | None = None
    kill_switch: KillSwitchPort | None = None
    sync_push: SyncPushPort | None = None
    gate_state: GateStatePort | None = None
    reconciliation: ReconciliationPort | None = None
    approvals: ApprovalsPort | None = None
    channels: ChannelsPort | None = None
    ops: OpsPort | None = None
    gate_policy: GatePolicyPort | None = field(default_factory=_core_policy)
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
