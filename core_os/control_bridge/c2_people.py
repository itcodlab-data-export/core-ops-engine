"""API port base, plus the approvals and channels ports. See c2_ports.py."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from typing import Any, Iterator

from .audit_store import Intent
from .errors import BridgeError
from .ports import read_port
from .service_aggregator import ControlBridge


class Port:
    def __init__(self, bridge: ControlBridge, schemas: Any, errors: Any) -> None:
        self.b, self.s, self.errors = bridge, schemas, errors
        self.kinds = {401: errors.Unauthenticated, 403: errors.Forbidden, 404: errors.NotFound,
                      409: errors.Conflict, 410: errors.Expired}

    @contextmanager
    def api_errors(self) -> Iterator[None]:
        try:
            yield
        except BridgeError as exc:
            raise self.kinds.get(exc.status, self.errors.ServiceUnavailable)(exc.code) from None

    @staticmethod
    def intent(i: Any) -> Intent:
        return Intent(i.action, i.target, i.actor, i.role, i.reason)

    def audit(self, row: Any) -> Any:
        return self.s.AuditRecord(**asdict(row))


class Approvals(Port):
    def tickets(self) -> Any:
        got = read_port(self.b.external.approvals.tickets)
        if not got.connected:
            raise self.errors.ServiceUnavailable(got.code)
        return tuple(self.s.Ticket(**asdict(t)) for t in got.value)

    def act(self, ticket_id: str, action: str, review_token: str | None, intent: Any) -> Any:
        port, asked, extra = self.b.external.approvals, self.intent(intent), {}
        with self.api_errors(), self.b.core():  # without a database there is no audit row, so refuse first
            if action == "REQUEST_TOKEN":
                state, extra = "IN_REVIEW", {"review_token": port.request_token(ticket_id, asked.actor)}
            elif action == "APPROVE":
                port.approve(ticket_id, review_token or "", asked.actor)
                state = "APPROVED"
            else:
                state, extra = "ABORTED", {"locks_released": port.abort(ticket_id, asked.actor, asked.reason) is True}
            audit = self.audit(self.b.record(asked))
        return self.s.ApprovalActionResponse(ticket_id=ticket_id, action=action, state=state, audit=audit, **extra)


class Channels(Port):
    def read(self) -> Any:
        with self.api_errors():
            c = self.b.channels()
        return self.s.ChannelState(channels=tuple(self.s.ConnectedChannel(**x) for x in c["channels"]),
                                   adapters=tuple(self.s.AdapterHealth(**asdict(a)) for a in c["adapters"]))

    def start_onboarding(self, channel: str, account_ref: str, intent: Any) -> Any:
        port = self.b.external.onboarding
        if port is None:
            raise self.errors.ServiceUnavailable("SERVICE_NOT_CONFIGURED")
        with self.api_errors(), self.b.core():
            onboarding_id, status = port(channel, account_ref, intent.actor)
            audit = self.audit(self.b.record(self.intent(intent)))
        return self.s.OnboardingResponse(onboarding_id=onboarding_id, channel=channel, account_ref=account_ref,
                                         status=status, audit=audit)
