"""Shared pieces of the control bridge tests. Every value is invented."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from core_os import mbc
from core_os.control_bridge import ControlBridge, ExternalPorts
from core_os.control_bridge.auth import AuthConfig
from core_os.control_bridge.errors import Forbidden, NotFound
from core_os.control_bridge.extended_router import create_extended_router
from core_os.control_bridge.ports import ProbeReading, TicketReading, WatchdogReading
from core_os.eac import InMemoryEAC
from core_os.upe import UPE
from tests import helpers

NOW = datetime(2026, 12, 31, 6, 0, tzinfo=timezone.utc)
ENV = {"CONTROL_API_TOKEN": "admin-" + "x" * 32, "CONTROL_API_TOKEN_OPERATOR": "operator-" + "x" * 32,
       "CONTROL_API_TOKEN_AUDITOR": "auditor-" + "x" * 32}
REVIEW_TOKEN = "review-token-for-tests-only"
HASHES = [f"{n:064x}" for n in range(1, 10)]


class FakeApprovals:
    def __init__(self) -> None:
        self.issued = 0

    def tickets(self) -> tuple[TicketReading, ...]:
        return (TicketReading("t-1", "CONSENT_CONFLICT", "OPEN", "job-1", NOW, NOW + timedelta(minutes=15)),)

    def request_token(self, ticket_id: str, actor: str) -> str:
        if ticket_id != "t-1":
            raise NotFound("TICKET_NOT_FOUND")
        self.issued += 1
        return REVIEW_TOKEN

    def approve(self, ticket_id: str, token: str, actor: str) -> None:
        if token != REVIEW_TOKEN:
            raise Forbidden("REVIEW_TOKEN_INVALID")

    def abort(self, ticket_id: str, actor: str, reason: str) -> bool:
        return True


def healthy(**changes: Any) -> WatchdogReading:
    base = {"state": "HEALTHY", "reason": None, "heartbeat_at": NOW - timedelta(seconds=30),
            "probes": (ProbeReading("GATEWAY_ALIVE", True, 12.5), ProbeReading("TAILSCALE_UP", True, 3.0))}
    return WatchdogReading(**{**base, **changes})


def bridge(db: Any = None, tmp: Path | None = None, **ports: Any) -> ControlBridge:
    options: dict[str, Any] = {k: ports.pop(k) for k in ("review_bind", "a10_source") if k in ports}
    return ControlBridge(db, ExternalPorts(**ports), channels_dir=tmp or Path("/nonexistent/channels"),
                         clock=lambda: NOW, **options)


def client(b: ControlBridge, role: str | None = "ADMIN") -> TestClient:
    app = FastAPI()
    app.include_router(create_extended_router(b, AuthConfig.from_env(ENV)))
    name = "CONTROL_API_TOKEN" + ("" if role in (None, "ADMIN") else f"_{role}")
    headers = {} if role is None else {"Authorization": f"Bearer {ENV[name]}"}
    return TestClient(app, base_url="http://api.test", headers=headers, raise_server_exceptions=False)


def dispatch(db: Any, n: int, fail: Exception | None = None) -> str:
    """Run job n through the real UPE. With `fail` its result stays unknown. Returns the idempotency key."""
    helpers.make_job(db, n, account=f"acct-{n}")
    job = next(j for j in mbc.claim_batch(db, "w1", 5, used_cu_hours=1.0) if j.job_id == f"job-{n}")
    upe = UPE(db, InMemoryEAC(), branch_policy=helpers.BRANCH_POLICY, today=lambda: helpers.TODAY)
    decision = upe.authorize(job)
    assert decision.verdict == "ALLOW", decision
    upe.dispatch(job, decision.permit, helpers.RecordingProvider(fail=fail))
    with db.session() as conn:
        return conn.execute("SELECT idempotency_key FROM idempotency_keys WHERE job_id = %s", (job.job_id,)).fetchone()["idempotency_key"]


def challenge(db: Any, *ages: str, account: str = "acct-1") -> None:
    with db.session() as conn:
        for i, age in enumerate(ages):
            conn.execute("INSERT INTO account_events (account_id, branch, platform, job_id, kind, occurred_at) "
                         "VALUES (%s,'mail-b1','mail',%s,'CHALLENGE', now() - %s::interval)", (account, f"c-{account}-{i}", age))


def one(db: Any, sql: str, *args: Any) -> Any:
    with db.session() as conn:
        return conn.execute(sql, args).fetchone()
