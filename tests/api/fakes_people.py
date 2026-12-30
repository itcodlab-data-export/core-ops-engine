"""In-memory approvals, channels and ops ports for the API tests only."""
from __future__ import annotations

from datetime import timedelta

from api import schemas as s
from api.errors import Conflict, Forbidden, NotFound

from .fakes import NOW, Audit

REVIEW_TOKEN = "review-token-for-tests-only"


class Approvals:
    def __init__(self, audit: Audit) -> None:
        self.audit, self.state = audit, "OPEN"

    def tickets(self):
        return (s.Ticket(ticket_id="hitl_1", trigger="CONSENT_CONFLICT", state=self.state, subject_ref="job-1",
                         opened_at=NOW, deadline=NOW + timedelta(minutes=15)),)

    def act(self, ticket_id, action, review_token, intent):
        if ticket_id != "hitl_1":
            raise NotFound("TICKET_NOT_FOUND")
        extra = {}
        if action == "REQUEST_TOKEN":
            self.state, extra = "IN_REVIEW", {"review_token": REVIEW_TOKEN}
        elif action == "APPROVE":
            if self.state != "IN_REVIEW":
                raise Conflict("REVIEW_NOT_STARTED")
            if review_token != REVIEW_TOKEN:
                raise Forbidden("REVIEW_TOKEN_INVALID")
            self.state = "APPROVED"
        else:
            self.state, extra = "ABORTED", {"locks_released": True}
        return s.ApprovalActionResponse(ticket_id=ticket_id, action=action, state=self.state,
                                        audit=self.audit.write(intent), **extra)


class Channels:
    def __init__(self, audit: Audit) -> None:
        self.audit, self.open, self.adapter_count = audit, {}, 5

    def read(self):
        return s.ChannelState(
            channels=(s.ConnectedChannel(channel="mail", account_ref="acct-1", status="ACTIVE", warmup_day=9,
                                         warmup_daily_cap=5),),
            adapters=tuple(s.AdapterHealth(adapter=f"adapter-{n}", status="HEALTHY", checked_at=NOW)
                           for n in range(self.adapter_count)))

    def start_onboarding(self, channel, account_ref, intent):
        if (channel, account_ref) not in self.open:
            self.open[channel, account_ref] = s.OnboardingResponse(
                onboarding_id=f"onb-{len(self.open) + 1}", channel=channel, account_ref=account_ref,
                status="PENDING_OWNER_AUTH", audit=self.audit.write(intent))
        return self.open[channel, account_ref]


class Ops:
    def __init__(self) -> None:
        self.systems = ("AMB", "BDB", "HBC")

    def read(self):
        drill = s.RestoreDrill(status="OK", performed_at=NOW)
        return s.OpsResponse(
            backups=tuple(s.BackupHistory(system=x, status="OK", last_backup_at=NOW, restore_drills=(drill,))
                          for x in self.systems),
            dev_ledger=(s.DevLedgerEvent(event_id=1, kind="PR", ref="#3", commit_sha=None, status="merged",
                                         recorded_at=NOW),),
            suppression=s.SuppressionStatus(version=4, total=4),
            a10_inbound=(s.A10InboundEvent(event_id="evt-1", outcome="inbound_lead_suppressed", received_at=NOW),))
