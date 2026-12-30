"""Control plane app factory (CORE-023 part B).

Run:  uvicorn api.control_plane:create_app --factory
With no services plugged in, /healthz answers and every control endpoint is 503.
"""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError, ResponseValidationError
from pydantic import ValidationError
from starlette.responses import JSONResponse, Response

from .auth import AuthConfig, AuthMiddleware
from .errors import ControlError, ServiceUnavailable
from .ports import ControlServices
from .responses import error_response, validation_response
from .routers import approvals, channels, gates, ops, overview, reconciliation

PREFIX = "/api/v1/control"
log = logging.getLogger("core_os.api")


def create_app(services: ControlServices | None = None, auth: AuthConfig | None = None) -> FastAPI:
    # Docs routes are off: the schema is not public. app.openapi() still works for tooling.
    app = FastAPI(title="Core OS Control Plane", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.services = services or ControlServices()

    @app.middleware("http")
    async def no_store(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(AuthMiddleware, config=auth if auth is not None else AuthConfig.from_env())

    @app.exception_handler(ControlError)
    async def on_control_error(_: Request, exc: ControlError) -> JSONResponse:
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def on_bad_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        return validation_response(list(exc.errors()))

    async def on_bad_service_data(_: Request, exc: Exception) -> JSONResponse:
        log.error("service data broke the contract: %s", type(exc).__name__)
        return error_response(ServiceUnavailable("SERVICE_DATA_INVALID"))

    app.add_exception_handler(ResponseValidationError, on_bad_service_data)
    app.add_exception_handler(ValidationError, on_bad_service_data)
    app.add_exception_handler(Exception, on_bad_service_data)  # last resort: still no detail, no 2xx

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    for module in (overview, gates, reconciliation, approvals, channels, ops):
        app.include_router(module.router, prefix=PREFIX, tags=[module.__name__.rsplit(".", 1)[-1]])
    return app
