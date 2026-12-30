"""One error shape for every failure: {"error": {"code": ..., "fields": [...]}}."""
from __future__ import annotations

from starlette.responses import JSONResponse

from .errors import ControlError

NO_STORE = {"Cache-Control": "no-store"}


def error_response(exc: ControlError) -> JSONResponse:
    headers = dict(NO_STORE)
    if exc.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse({"error": {"code": exc.code, "fields": []}}, status_code=exc.status, headers=headers)


def validation_response(errors: list[dict]) -> JSONResponse:
    """422 names the bad fields only. Input values are never echoed: they may hold a review token."""
    fields = [{"field": ".".join(str(p) for p in e.get("loc", ())), "problem": str(e.get("type", "invalid"))}
              for e in errors]
    return JSONResponse({"error": {"code": "VALIDATION_ERROR", "fields": fields}}, status_code=422,
                        headers=NO_STORE)
