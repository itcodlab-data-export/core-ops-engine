"""The C2 port methods, each a thin translation between a repository and an api.schemas model."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .reconciliation_read import PAGE

if TYPE_CHECKING:
    from .api_bridge import ApiPorts


class _Port:
    def __init__(self, ports: "ApiPorts") -> None:
        self.p, self.s = ports, ports.s


class Overview(_Port):
    def read(self) -> Any:
        return self.s.OverviewReading(**self.p.run(self.p.reads.overview))


class KillSwitch(_Port):
    def set(self, engaged: bool, intent: Any) -> Any:
        result = self.p.run(self.p.writes.toggle_kill_switch, engaged, self.p.actor(intent), intent.reason)
        return self.p.record(result.audit)  # the API calls the push port itself, right after this


class Gates(_Port):
    def read(self) -> Any:
        return self.s.GateState(**self.p.run(self.p.reads.gates))

    def set_paused(self, channel: str, paused: bool, intent: Any) -> Any:
        result = self.p.run(self.p.writes.pause_or_resume_channel, channel, paused, self.p.actor(intent), intent.reason)
        return self.p.record(result.audit)


class Reconciliation(_Port):
    def read(self, limit: int) -> Any:
        """Joins 50-row pages until each list has `limit` rows or the tables end."""
        names = ("policy_decisions", "execution_ledger", "queue")
        lists: dict[str, list] = {n: [] for n in names}
        cursor = None
        while True:
            page = self.p.run(self.p.reads.reconciliation, cursor)
            for name in names:
                lists[name].extend(page[name])
            cursor = page["next_cursor"]
            if cursor is None or all(len(lists[n]) >= limit or len(page[n]) < PAGE for n in names):
                break  # each list is long enough or has ended
        return self.s.ReconciliationResponse(**{n: rows[:limit] for n, rows in lists.items()})

    def find(self, job_id: str) -> Any:
        row = self.p.run(self.p.writes.find_dispatch, job_id)
        return self.s.DispatchRecord(**{**row, "resolution_audit": self.p.record(row["resolution_audit"])})

    def provider_check(self, job_id: str, idempotency_key: str) -> str:
        return self.p.run(self.p.writes.provider_check, job_id, idempotency_key)

    def resolve(self, job_id: str, idempotency_key: str, state: str, intent: Any) -> Any:
        action = intent.action.removeprefix("RECONCILE_")
        result = self.p.run(self.p.writes.resolve_reconciliation, job_id, action, idempotency_key,
                            self.p.actor(intent), intent.reason)
        if result.audit is None:
            raise self.p.e.Conflict("ALREADY_RESOLVED")  # an inbound event settled it a moment earlier
        return self.p.record(result.audit)


class Approvals(_Port):
    def tickets(self) -> Any:
        return tuple(self.s.Ticket(**row) for row in self.p.run(self.p.reads.approvals))

    def act(self, ticket_id: str, action: str, review_token: str | None, intent: Any) -> Any:
        result = self.p.run(self.p.writes.record_approval_action, ticket_id, action, self.p.actor(intent),
                            intent.reason, review_token=review_token)
        return self.s.ApprovalActionResponse(ticket_id=ticket_id, action=action, audit=self.p.record(result.audit),
                                             **result.data)


class Channels(_Port):
    def read(self) -> Any:
        return self.s.ChannelState(**self.p.run(self.p.reads.channels))

    def start_onboarding(self, channel: str, account_ref: str, intent: Any) -> Any:
        result = self.p.run(self.p.writes.record_onboarding_request, channel, account_ref, self.p.actor(intent),
                            intent.reason)
        return self.s.OnboardingResponse(channel=channel, account_ref=account_ref, audit=self.p.record(result.audit),
                                         **result.data)


class Ops(_Port):
    def read(self) -> Any:
        return self.s.OpsResponse(**self.p.run(self.p.reads.ops))
