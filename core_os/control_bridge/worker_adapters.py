"""Adapters from the other core modules to the bridge ports. Written against their public behaviour, without
importing them, so this package works before those branches are merged.

  hitl gate (core_os/hitl) -> HitlApprovals       channel loader (core_os/cluster) -> channel_validator
  breaker + heartbeat (core_os/watchdog) -> watchdog_port    deliverability.run_all -> deliverability_port
  backup runner and drill (core_os/backup_vault) -> backup_reading     outbox + EAC client -> sync_push_port
"""
from __future__ import annotations

import re
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

from .. import outbox
from ..db import Database
from ..eac import EACClient
from .errors import BridgeError, Conflict, Expired, Forbidden, NotFound
from .ports import BackupReading, CheckReading, ProbeReading, TicketReading, WatchdogReading

MAX_PUSH_ROUNDS = 10
_HITL_ERRORS: dict[str, tuple[type[BridgeError], str]] = {
    "UnknownTicketError": (NotFound, "TICKET_NOT_FOUND"),
    "InvalidReviewToken": (Forbidden, "REVIEW_TOKEN_INVALID"),
    "TicketExpiredError": (Expired, "TICKET_EXPIRED"),
    "InvalidTransitionError": (Conflict, "TICKET_STATE_CONFLICT"),
}


@contextmanager
def _hitl() -> Iterator[None]:
    try:
        yield
    except Exception as exc:  # noqa: BLE001 - unknown failures become a plain 503
        kind, code = _HITL_ERRORS.get(type(exc).__name__, (BridgeError, "APPROVALS_UNAVAILABLE"))
        raise kind(code) from None


def _utc(epoch_s: float) -> datetime:
    return datetime.fromtimestamp(epoch_s, tz=timezone.utc)


class HitlApprovals:
    """core_os.hitl.HitlGate as an ApprovalsPort for one tenant (AUDIT-1: the D3 tenant check reaches the API).

    The gate has no list call, so ids come from its audit log; tickets of other tenants are left out of the list
    and read as unknown (404) for every action. There is no port without a tenant.
    """

    def __init__(self, gate: Any, *, tenant_id: str) -> None:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("HitlApprovals needs the tenant of this control API")
        self._gate, self._tenant = gate, tenant_id

    def _mine(self, ticket_id: str) -> Any | None:
        try:
            return self._gate.get(ticket_id, tenant_id=self._tenant)
        except Exception as exc:  # noqa: BLE001 - only "not this tenant's / unknown" is skipped
            if type(exc).__name__ == "UnknownTicketError":
                return None
            raise

    def tickets(self) -> tuple[TicketReading, ...]:
        with _hitl():
            self._gate.sweep()  # past-deadline tickets are aborted before they are shown
            found = [t for t in (self._mine(e.ticket_id) for e in self._gate.audit.events if e.event == "OPENED") if t]
        return tuple(TicketReading(t.ticket_id, t.trigger.value, t.state.value, t.subject_ref, _utc(t.opened_at),
                                   _utc(t.deadline), t.reviewer) for t in reversed(found))

    def request_token(self, ticket_id: str, actor: str) -> str:
        with _hitl():
            return self._gate.begin_review(ticket_id, reviewer=actor, tenant_id=self._tenant)

    def approve(self, ticket_id: str, token: str, actor: str) -> None:
        with _hitl():
            self._gate.approve(ticket_id, token=token, reviewer=actor, tenant_id=self._tenant)

    def abort(self, ticket_id: str, actor: str, reason: str) -> bool:
        with _hitl():
            self._gate.abort(ticket_id, actor=actor, reason=reason, tenant_id=self._tenant)
            return ticket_id not in self._gate.pending_releases()


def watchdog_port(breaker: Any, last_report: Callable[[], Any], *, monotonic: Callable[[], float] = time.monotonic,
                  clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> Callable[[], WatchdogReading]:
    """Heartbeat reports carry a monotonic time; it is turned into a wall-clock time here."""
    def read() -> WatchdogReading:
        report = last_report()
        if report is None:
            return WatchdogReading(breaker.state, breaker.reason, None)
        return WatchdogReading(breaker.state, breaker.reason, clock() - timedelta(seconds=monotonic() - report.at),
                               tuple(ProbeReading(p.name, p.ok, p.latency_ms) for p in report.results))
    return read


def channel_validator(load_channel: Callable[[Path], Any]) -> Callable[[Path], list[str]]:
    """core_os.cluster.channel_loader.load_channel: a refused channel carries its problems in .reason."""
    def check(folder: Path) -> list[str]:
        try:
            load_channel(folder)
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ != "ChannelContractFrozenError":
                raise
            return [p.strip() for p in str(exc.reason).split(";") if p.strip()] or ["contract refused"]
        return []
    return check


def deliverability_port(latest: Callable[[], tuple[Any, datetime] | None]) -> Callable[[], Sequence[CheckReading] | None]:
    """The newest (Report, run time) of core_os.deliverability.run_all. The domain name is left out."""
    def read() -> Sequence[CheckReading] | None:
        got = latest()
        if got is None:
            return None
        report, at = got
        return tuple(CheckReading(r.check_id, r.title, r.passed is True, at) for r in report.results)
    return read


def _backup_time(backup_id: str | None) -> datetime | None:
    m = re.match(r"(\d{8}T\d{6})Z-", backup_id or "")
    return datetime.strptime(m.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc) if m else None


def backup_reading(system: str, report: Any | None, drills: Iterable[tuple[Any, datetime]] = ()) -> BackupReading:
    """The last BackupReport of one stream and its (RestoreDrillResult, run time) history."""
    status = "UNKNOWN" if report is None else "OK" if report.ok is True else "FAILED"
    return BackupReading(system, status, _backup_time(report.backup_id) if status == "OK" else None,
                         tuple(("OK" if d.passed is True else "FAILED", at) for d, at in drills))


def sync_push_port(db: Database, eac: EACClient) -> Callable[[], bool]:
    """Flush the outbox. True only when no kill switch event is still waiting or stuck."""
    def push() -> bool:
        for _ in range(MAX_PUSH_ROUNDS):
            if outbox.run_once(db, eac).failed:
                return False
            with db.session() as conn:
                left = conn.execute("SELECT count(*) FILTER (WHERE status = 'PENDING') AS pending, "
                                    "count(*) FILTER (WHERE status = 'DLQ') AS stuck FROM transactional_outbox "
                                    "WHERE topic = 'eac.kill_switch' AND status <> 'PROCESSED'").fetchone()
            if left["pending"] == 0:
                return left["stuck"] == 0
        return False
    return push
