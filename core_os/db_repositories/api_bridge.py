"""Plugs the repositories into the C2 API without changing a line in api/.

Run:  uvicorn core_os.db_repositories.api_bridge:create_control_app --factory
Needs NEON_DSN, CONTROL_TENANT_ID and the CONTROL_API_TOKEN* variables. EAC_WORKER_URL,
EAC_SYNC_TOKEN and EAC_REVALIDATE_TOKEN enable the kill-switch push; without them a change is
stored and reported as PENDING_RETRY. api/ is imported inside the functions, so this module
loads before that package is merged.
"""
from __future__ import annotations

import os
from typing import Any, Callable, Mapping

from core_os import outbox
from core_os.eac import EACClient, HttpEACClient
from core_os.tenant_guard.admin_audit_chain import AuditActor, AuditRow
from core_os.tenant_guard.api_rate_limiter import RateLimitMiddleware
from core_os.tenant_guard.auth_lockout import MIN_KEY_BYTES as MIN_LOCKOUT_KEY_BYTES, AuthLockoutMiddleware, PgLockoutStore
from core_os.tenant_guard.rls_context import check_tenant_id

from . import errors as repo_errors
from .connection_pool import NeonConnections
from .control_read_repo import ControlReadRepo
from .control_write_repo import ControlWriteRepo


class ApiPorts:
    """One object that fills every C2 port. s = api.schemas, e = api.errors."""

    def __init__(self, conns: NeonConnections, tenant_id: str, prefixes: Mapping[str, str],
                 eac: EACClient | None) -> None:
        from api import errors, schemas
        self.s, self.e = schemas, errors
        self.reads, self.writes = ControlReadRepo(conns, tenant_id), ControlWriteRepo(conns, tenant_id)
        self._conns, self._prefixes, self._eac = conns, prefixes, eac

    def run(self, call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return call(*args, **kwargs)
        except repo_errors.RepositoryError as exc:
            kinds = {repo_errors.NotFoundError: self.e.NotFound, repo_errors.ConflictError: self.e.Conflict,
                     repo_errors.ExpiredError: self.e.Expired, repo_errors.RefusedError: self.e.Forbidden}
            raise kinds.get(type(exc), self.e.ServiceUnavailable)(exc.code) from None

    def actor(self, intent: Any) -> AuditActor:
        return AuditActor(intent.role, self._prefixes[intent.role])

    def record(self, row: AuditRow | None) -> Any:
        return row and self.s.AuditRecord(
            audit_id=f"{row.tenant_id}:{row.seq}", action=row.action, target=row.target_id, role=row.actor_role,
            actor=f"control:{row.actor_role.lower()}", reason=row.reason, recorded_at=row.created_at_utc)

    def push(self) -> bool:
        if self._eac is None:
            return False
        report = outbox.run_once(self._conns, self._eac)
        return not report.failed and report.dlq == 0


def build_control_services(conns: NeonConnections, tenant_id: str, prefixes: Mapping[str, str],
                           eac: EACClient | None = None) -> Any:
    from api.ports import ControlServices

    from . import api_ports as p
    ports = ApiPorts(conns, check_tenant_id(tenant_id), prefixes, eac)
    return ControlServices(
        overview=p.Overview(ports), kill_switch=p.KillSwitch(ports), sync_push=ports, gate_state=p.Gates(ports),
        reconciliation=p.Reconciliation(ports), approvals=p.Approvals(ports), channels=p.Channels(ports),
        ops=p.Ops(ports))


def create_control_app(env: Mapping[str, str] | None = None) -> Any:
    from api.auth import AuthConfig
    from api.control_plane import create_app
    source = os.environ if env is None else env
    conns = NeonConnections.from_env(source)
    tenant = source.get("CONTROL_TENANT_ID", "")
    if not tenant:
        raise repo_errors.RepositoryNotConfiguredError("CONTROL_TENANT_NOT_CONFIGURED")
    auth = AuthConfig.from_env(source)
    prefixes = {role: digest.hex()[:12] for role, digest in auth.digests.items()}
    app = create_app(build_control_services(conns, tenant, prefixes, eac_client_from(source)), auth)
    key = source.get("CONTROL_API_LOCKOUT_KEY", "").encode()
    if len(key) < MIN_LOCKOUT_KEY_BYTES:
        raise repo_errors.RepositoryNotConfiguredError("LOCKOUT_KEY_NOT_CONFIGURED")
    proxies = [p for p in source.get("CONTROL_API_TRUSTED_PROXIES", "").split(",") if p.strip()]
    app.add_middleware(AuthLockoutMiddleware, store=PgLockoutStore(conns.session), tenant_id=tenant, key=key,
                       is_valid_token=lambda token: _token_valid(auth, token), trusted_proxies=proxies)
    app.add_middleware(RateLimitMiddleware)  # added last, so it runs first (write budgets)
    return app


def eac_client_from(source: Mapping[str, str]) -> HttpEACClient | None:
    """AUDIT-1: every EAC value comes from the same env as the rest of the app (not partly from os.environ)."""
    url, sync, reval = (source.get(n, "") for n in ("EAC_WORKER_URL", "EAC_SYNC_TOKEN", "EAC_REVALIDATE_TOKEN"))
    if not (url and sync and reval):
        return None
    key = source.get("EAC_ATTEST_KEY", "")
    return HttpEACClient(url, sync, reval, attest_keys={source.get("EAC_ATTEST_KID", "k1"): key} if key else {},
                         allowed_origins=source.get("EAC_ALLOWED_ORIGINS", "").split(","),
                         tenant_id=source.get("EAC_TENANT_ID", "default"),
                         allow_loopback=source.get("EAC_ALLOW_LOOPBACK_TEST") == "1")


def _token_valid(auth: Any, token: str) -> bool:
    try:
        auth.authenticate(f"Bearer {token}")
    except Exception:  # noqa: BLE001 - any refusal = not a valid token
        return False
    return True
