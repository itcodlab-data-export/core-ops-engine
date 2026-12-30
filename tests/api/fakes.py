"""In-memory ports for the API tests only. Production code never imports this file."""
from __future__ import annotations

from datetime import datetime, timezone

from api import schemas as s
from api.errors import NotFound

NOW = datetime(2026, 12, 31, 6, 0, tzinfo=timezone.utc)
KEY = "ik_" + "a" * 64
OTHER_KEY = "ik_" + "b" * 64


class Audit:
    def __init__(self) -> None:
        self.rows: list[s.AuditRecord] = []

    def write(self, intent: s.AuditIntent) -> s.AuditRecord:
        row = s.AuditRecord(audit_id=f"audit-{len(self.rows) + 1}", recorded_at=NOW, **intent.model_dump())
        self.rows.append(row)
        return row


class Overview:
    def __init__(self) -> None:
        self.values = dict(
            kill_switch_engaged=False, neon_used_cu_hours=20.0, neon_budget_cu_hours=100.0,
            eac_watermark_lag_ms=5_000, eac_daily_quota_percent=12.5, kv_cache="HEALTHY",
            gateway=s.GatewayStatus(state="HEALTHY", last_heartbeat_at=NOW),
            channels=s.ChannelCounts(active=2, paused=1, total=3))

    def read(self):
        return s.OverviewReading(**self.values)


class KillSwitch:
    def __init__(self, audit: Audit) -> None:
        self.audit, self.engaged = audit, False

    def set(self, engaged, intent):
        self.engaged = engaged
        return self.audit.write(intent)


class SyncPush:
    def __init__(self) -> None:
        self.calls, self.result = 0, True

    def push(self):
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class GateState:
    def __init__(self, audit: Audit) -> None:
        self.audit, self.paused = audit, {"mail": False}
        self.checks = [s.DeliverabilityCheck(check_id=i, status="PASS", checked_at=NOW) for i in s.CD_IDS]

    def read(self):
        return s.GateState(
            deliverability=tuple(self.checks), rollout=(s.RolloutWave(branch="mail-b1", platform="mail", wave=5),),
            channels=tuple(s.ChannelPauseState(channel=c, paused=p) for c, p in self.paused.items()))

    def set_paused(self, channel, paused, intent):
        if channel not in self.paused:
            raise NotFound("CHANNEL_NOT_FOUND")
        self.paused[channel] = paused
        return self.audit.write(intent)


class Reconciliation:
    def __init__(self, audit: Audit) -> None:
        self.audit, self.state, self.check, self.saved, self.writes = audit, "RECONCILIATION_REQUIRED", "SENT", None, 0
        self.last_limit = None

    def read(self, limit):
        self.last_limit = limit
        return s.ReconciliationResponse(
            policy_decisions=(s.PolicyDecision(decision_id=1, job_id="job-1", decision="ALLOW", decided_at=NOW,
                                               rule_triggered="T1_REVALIDATED", jurisdiction="US",
                                               suppression_version=4),),
            execution_ledger=(s.LedgerEntry(entry_id=1, job_id="job-1", idempotency_key=KEY, from_state="NEW",
                                            to_state="PENDING", fencing_token=1, reason="", recorded_at=NOW),),
            queue=(s.QueueItem(job_id="job-1", idempotency_key=KEY, state="RECONCILIATION_REQUIRED", branch="mail-b1",
                               channel="mail", provider_check=self.check, since=NOW),))

    def find(self, job_id):
        if job_id != "job-1":
            raise NotFound("JOB_NOT_FOUND")
        return s.DispatchRecord(job_id=job_id, idempotency_key=KEY, state=self.state, resolution_audit=self.saved)

    def provider_check(self, job_id, idempotency_key):
        return self.check

    def resolve(self, job_id, idempotency_key, state, intent):
        self.writes += 1
        self.state, self.saved = state, self.audit.write(intent)
        return self.saved
