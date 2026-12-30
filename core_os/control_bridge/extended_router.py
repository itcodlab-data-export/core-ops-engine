"""/api/v1/control/extended/*: the seven feeds, a wiring status and the guarded resolve.

Mounts into the control plane app with one line and also works alone. Every request is authenticated here,
before its body is parsed, whether or not the host app has its own auth. Every failure has the API's shape:
{"error": {"code": ..., "fields": [...]}}.
"""
from __future__ import annotations

import logging
from dataclasses import asdict
from typing import Annotated, Any, Callable, Literal

from fastapi import APIRouter, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError, ResponseValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from . import feed_gates, models as m, models_feeds as f
from .audit_store import Intent
from .auth import OPERATORS, READERS, AuthConfig, Principal
from .errors import BridgeError
from .extended_feeds import MAX_PAGE, ExtendedFeeds
from .service_aggregator import ControlBridge

PREFIX = "/api/v1/control/extended"
log = logging.getLogger("core_os.control_bridge")
Limit = Annotated[int, Query(ge=1, le=MAX_PAGE)]
After = Annotated[str, Query(pattern=r"^[A-Za-z0-9:_.\-]{0,128}$")]
JobId = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}$")]


def _error(status: int, code: str, fields: list[dict[str, str]] | None = None) -> JSONResponse:
    headers = {"Cache-Control": "no-store"} | ({"WWW-Authenticate": "Bearer"} if status == 401 else {})
    return JSONResponse({"error": {"code": code, "fields": fields or []}}, status_code=status, headers=headers)


def _route_class(auth: AuthConfig) -> type[APIRoute]:
    class BridgeRoute(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Any]:
            inner = super().get_route_handler()

            async def handler(request: Request) -> Response:
                try:
                    request.state.bridge_principal = auth.authenticate(request.headers.get("authorization"))
                    response = await inner(request)
                except BridgeError as exc:
                    return _error(exc.status, exc.code)
                except RequestValidationError as exc:  # names the bad fields, never echoes a value
                    return _error(422, "VALIDATION_ERROR", [
                        {"field": ".".join(str(p) for p in e.get("loc", ())), "problem": str(e.get("type", "invalid"))}
                        for e in exc.errors()])
                except ResponseValidationError:
                    log.error("extended feed broke its contract: %s", request.url.path)
                    return _error(503, "SERVICE_DATA_INVALID")
                except Exception as exc:  # noqa: BLE001 - last resort: no detail, no 2xx
                    log.error("extended feed failed: %s", type(exc).__name__)
                    return _error(503, "SERVICE_UNAVAILABLE")
                response.headers["Cache-Control"] = "no-store"
                return response
            return handler
    return BridgeRoute


def _who(request: Request, allowed: frozenset[str]) -> Principal:
    return request.state.bridge_principal.need(allowed)


def create_extended_router(bridge: ControlBridge, auth: AuthConfig | None = None) -> APIRouter:
    router = APIRouter(prefix=PREFIX, tags=["extended"], route_class=_route_class(auth or AuthConfig.from_env()))
    feeds = ExtendedFeeds(bridge)

    @router.get("/status", response_model=m.StatusResponse)
    def status(request: Request) -> Any:
        _who(request, READERS)
        return {"connections": bridge.connections(), "generated_at": bridge.clock()}

    @router.get("/channel-validation", response_model=m.Envelope[m.ChannelValidation])
    def channel_validation(request: Request) -> Any:
        _who(request, READERS)
        return feeds.channel_validation()

    @router.get("/strikes", response_model=m.Envelope[m.StrikeLadder])
    def strikes(request: Request, after: After = "", limit: Limit = 100) -> Any:
        _who(request, READERS)
        return feeds.strike_ladder(after, limit)

    @router.get("/gate-matrix", response_model=m.Envelope[f.GateMatrix])
    def gate_matrix(request: Request, hours: Annotated[int, Query(ge=1, le=feed_gates.MAX_HOURS)] = 24) -> Any:
        _who(request, READERS)
        return feeds.gate_matrix(hours)

    @router.get("/rate-limits", response_model=m.Envelope[f.RateLimits])
    def rate_limits(request: Request, after: After = "", limit: Limit = 100) -> Any:
        _who(request, READERS)
        return feeds.rate_limits(after, limit)

    @router.get("/watchdog", response_model=m.Envelope[f.Watchdog])
    def watchdog(request: Request) -> Any:
        _who(request, READERS)
        return feeds.watchdog()

    @router.get("/suppression", response_model=m.Envelope[f.SuppressionPage])
    def suppression(request: Request, scope: Literal["global", "tenant"] = "global",
                    tenant_ref: Annotated[str | None, Query(max_length=128)] = None,
                    cursor: Annotated[str | None, Query(max_length=64)] = None, limit: Limit = 50) -> Any:
        _who(request, READERS)
        return feeds.suppression(scope, tenant_ref, cursor, limit)

    @router.post("/approvals/{ticket_id}/review-link", response_model=m.Envelope[m.ReviewLinkData])
    def review_link(request: Request, ticket_id: JobId) -> Any:
        return feeds.review_link(ticket_id, _who(request, OPERATORS).actor)

    @router.post("/reconciliation/{job_id}/resolve", response_model=m.ResolveResult)
    def resolve(request: Request, job_id: JobId, body: m.ResolveBody) -> Any:
        who = _who(request, OPERATORS)
        intent = Intent(f"RECONCILE_{body.action}", job_id, who.actor, who.role, body.reason)
        return asdict(bridge.resolve(job_id, body.idempotency_key, body.action, intent))

    return router
