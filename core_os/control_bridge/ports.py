"""Ports to services that live outside the core tables. Every port is optional.

A port that is missing, fails or answers something malformed gives an Unavailable reading with a code.
The bridge never fills the gap with a guess.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Generic, Protocol, Sequence, TypeVar

T = TypeVar("T")
log = logging.getLogger("core_os.control_bridge")

NOT_CONNECTED = "NOT_CONNECTED"
PORT_FAILED = "PORT_FAILED"
PORT_DATA_INVALID = "PORT_DATA_INVALID"
ADAPTER_NAMES = ("mail", "signal", "analytics", "media", "a10-web")
BACKUP_SYSTEMS = ("AMB", "BDB", "HBC")


@dataclass(frozen=True)
class Reading(Generic[T]):
    connected: bool
    value: T | None = None
    code: str | None = None


def ready(value: T) -> Reading[T]:
    return Reading(True, value)


def unavailable(code: str = NOT_CONNECTED) -> Reading[Any]:
    return Reading(False, None, code)


def read_port(port: Callable[..., T] | None, *args: Any) -> Reading[T]:
    if port is None:
        return unavailable()
    try:
        value = port(*args)
    except Exception as exc:  # noqa: BLE001 - any port failure is "unavailable", never a crash or a guess
        log.warning("control port failed: %s", type(exc).__name__)
        return unavailable(PORT_FAILED)
    return ready(value) if value is not None else unavailable(PORT_DATA_INVALID)


@dataclass(frozen=True)
class EacReading:
    watermark_lag_ms: int | None
    daily_quota_percent: float | None


@dataclass(frozen=True)
class ProbeReading:
    name: str
    ok: bool
    latency_ms: float | None


@dataclass(frozen=True)
class WatchdogReading:
    state: str                    # HEALTHY | GATEWAY_DEGRADED
    reason: str | None
    heartbeat_at: datetime | None
    probes: tuple[ProbeReading, ...] = ()


@dataclass(frozen=True)
class CheckReading:
    check_id: str                 # CD-01 .. CD-10
    name: str
    passed: bool
    checked_at: datetime | None


@dataclass(frozen=True)
class AdapterReading:
    adapter: str
    status: str                   # HEALTHY | DEGRADED | DOWN | UNKNOWN
    checked_at: datetime | None = None


@dataclass(frozen=True)
class BackupReading:
    system: str
    status: str                   # OK | FAILED | UNKNOWN
    last_backup_at: datetime | None
    drills: tuple[tuple[str, datetime], ...] = ()


@dataclass(frozen=True)
class TicketReading:
    ticket_id: str
    trigger: str
    state: str
    subject_ref: str
    opened_at: datetime
    deadline: datetime
    reviewer: str | None = None


@dataclass(frozen=True)
class TenantSuppressionRow:
    row_id: int
    suppression_version: int
    contact_key: str
    reason: str
    source: str
    created_at: datetime


class ApprovalsPort(Protocol):
    """Human approval tickets. Raises control_bridge.errors for every refusal."""
    def tickets(self) -> Sequence[TicketReading]: ...
    def request_token(self, ticket_id: str, actor: str) -> str: ...
    def approve(self, ticket_id: str, token: str, actor: str) -> None: ...
    def abort(self, ticket_id: str, actor: str, reason: str) -> bool:
        """True when the locks are released, False while the release is being retried."""


@dataclass(frozen=True)
class ExternalPorts:
    neon_used_cu_hours: Callable[[], float] | None = None
    eac_status: Callable[[], EacReading] | None = None
    sync_push: Callable[[], bool] | None = None
    watchdog: Callable[[], WatchdogReading] | None = None
    kv_status: Callable[[], str] | None = None
    deliverability: Callable[[], Sequence[CheckReading]] | None = None
    adapters: Callable[[], Sequence[AdapterReading]] | None = None
    backups: Callable[[], Sequence[BackupReading]] | None = None
    approvals: ApprovalsPort | None = None
    provider_check: Callable[[str, str], str] | None = None       # (job_id, key) -> SENT | NOT_SENT | UNKNOWN
    onboarding: Callable[[str, str, str], tuple[str, str]] | None = None  # (channel, account, actor) -> (id, status)
    channel_validator: Callable[[Path], Sequence[str]] | None = None      # one channel folder -> problems
    tenant_suppression: Callable[[str, tuple[int, int] | None, int], Sequence[TenantSuppressionRow]] | None = None
