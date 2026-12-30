"""Plugs the bridge into the control plane API (api/): real data behind its endpoints.

core_os never imports api. The host app passes its own modules in:

    services = build_services(bridge, api.ports, api.schemas, api.errors)
    app = create_app(services)

A slot whose service is not wired stays empty, so the API answers 503 SERVICE_NOT_CONFIGURED for it.
"""
from __future__ import annotations

from dataclasses import asdict
from typing import Any

from ..cu_guard import NEON_FREE_CU_HOURS
from .c2_people import Approvals, Channels, Port
from .feed_watchdog import read as read_watchdog
from .reconcile import find, provider_check
from .service_aggregator import ControlBridge


class Overview(Port):
    def read(self) -> Any:
        with self.api_errors():
            o = self.b.overview()
        dog = read_watchdog(o["watchdog"], self.b.clock()) if o["watchdog"] else None
        gateway = self.s.GatewayStatus(state=dog["state"], reason=dog["reason"] or ("HEARTBEAT_STALE" if dog["heartbeat_stale"] else None),
                                       last_heartbeat_at=dog["heartbeat_at"]) if dog else self.s.GatewayStatus(
            state="UNKNOWN", reason=o["watchdog_code"])
        eac = o["eac"]
        return self.s.OverviewReading(
            kill_switch_engaged=o["kill_switch"].engaged, kill_switch_changed_at=o["kill_switch"].changed_at,
            neon_used_cu_hours=o["neon_used_cu_hours"], neon_budget_cu_hours=NEON_FREE_CU_HOURS,
            eac_watermark_lag_ms=eac.watermark_lag_ms if eac else None,
            eac_daily_quota_percent=eac.daily_quota_percent if eac else None,
            gateway=gateway, channels=self.s.ChannelCounts(**o["channels"]), kv_cache=o["kv_cache"])


class KillSwitch(Port):
    def set(self, engaged: bool, intent: Any) -> Any:
        with self.api_errors():
            return self.audit(self.b.set_kill_switch(engaged, self.intent(intent)))


class SyncPush(Port):
    def push(self) -> bool:
        return self.b.push()


class GateState(Port):
    def read(self) -> Any:
        with self.api_errors():
            g = self.b.gate_state()
        return self.s.GateState(
            deliverability=tuple(self.s.DeliverabilityCheck(
                check_id=c.check_id, name=c.name, status="PASS" if c.passed is True else "FAIL",
                checked_at=c.checked_at) for c in g["deliverability"]),
            rollout=tuple(self.s.RolloutWave(**r) for r in g["rollout"]),
            channels=tuple(self.s.ChannelPauseState(**c) for c in g["channels"]))

    def set_paused(self, channel: str, paused: bool, intent: Any) -> Any:
        """Refused: neither UPE nor the shield reads a channel pause, so saving one would not stop a send."""
        raise self.errors.ServiceUnavailable("CHANNEL_PAUSE_NOT_ENFORCED")


class Reconciliation(Port):
    def read(self, limit: int) -> Any:
        with self.api_errors():
            r = self.b.reconciliation(limit)
        return self.s.ReconciliationResponse(
            policy_decisions=tuple(self.s.PolicyDecision(**x) for x in r["policy_decisions"]),
            execution_ledger=tuple(self.s.LedgerEntry(**x) for x in r["execution_ledger"]),
            queue=tuple(self.s.QueueItem(**x) for x in r["queue"]))

    def find(self, job_id: str) -> Any:
        with self.api_errors(), self.b.core() as db:
            d = find(db, self.b.audit, job_id)
        return self.s.DispatchRecord(job_id=d.job_id, idempotency_key=d.idempotency_key, state=d.state,
                                     resolution_audit=self.audit(d.audit) if d.audit else None)

    def provider_check(self, job_id: str, idempotency_key: str) -> str:
        return provider_check(self.b.external.provider_check, job_id, idempotency_key)

    def resolve(self, job_id: str, idempotency_key: str, state: str, intent: Any) -> Any:
        """The API has checked the provider already. The bridge checks again: its guard never depends on a caller."""
        action = {"CONFIRMED": "CONFIRM", "ABORTED": "SAFE_ABORT"}[state]
        with self.api_errors():
            done = self.b.resolve(job_id, idempotency_key, action, self.intent(intent))
        if done.replayed:  # another request settled it in between; its audit row is not ours to claim
            raise self.errors.Conflict("ALREADY_RESOLVED")
        return self.audit(done.audit)


class Ops(Port):
    def read(self) -> Any:
        with self.api_errors():
            o = self.b.ops()
        return self.s.OpsResponse(
            backups=tuple(self.s.BackupHistory(
                system=b.system, status=b.status, last_backup_at=b.last_backup_at,
                restore_drills=tuple(self.s.RestoreDrill(status=x, performed_at=at) for x, at in b.drills))
                for b in o["backups"]),
            dev_ledger=tuple(self.s.DevLedgerEvent(**e) for e in o["dev_ledger"]),
            suppression=self.s.SuppressionStatus(**o["suppression"]),
            a10_inbound=tuple(self.s.A10InboundEvent(outcome="processed", **e) for e in o["a10_inbound"]))


def build_services(bridge: ControlBridge, ports: Any, schemas: Any, errors: Any) -> Any:
    make = {"overview": Overview, "kill_switch": KillSwitch, "gate_state": GateState, "channels": Channels,
            "reconciliation": Reconciliation, "ops": Ops} if bridge.database is not None else {}
    if bridge.external.sync_push is not None:
        make["sync_push"] = SyncPush
    if bridge.external.approvals is not None:
        make["approvals"] = Approvals
    return ports.ControlServices(clock=bridge.clock, **{k: cls(bridge, schemas, errors) for k, cls in make.items()})
