"""Contract doctor: do the API, the extended feeds and the dashboard still agree?

Checks 1. every field the dashboard reads against the API's declared schema, 2. every body the dashboard sends,
3. the seven feeds against their pinned contract, 4. auth: no token, a wrong token and a read-only token are
refused on every route. Runs in this process: no network, no database, throwaway tokens. A part that cannot be
checked is a failure, never a pass.
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any, Iterable, Mapping

from . import schema_diff, ts_contract
from .asgi_probe import status_of
from .doctor_routes import CORE, EXTENDED
from .wire import PREFIX, CliError

ROOT = Path(__file__).resolve().parent.parent.parent
CONTRACT_TS = ROOT / "apps" / "dashboard" / "src" / "lib" / "contract.ts"
PINNED = Path(__file__).with_name("expected_contract.json")


def _check(name: str, problems: Iterable[str]) -> dict[str, Any]:
    found = list(problems)
    return {"name": name, "ok": not found, "problems": found}


def _routes(routes: Any, expected: Mapping[str, Any], doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    checks = []
    for method, path, name, bodies in routes:
        label = f"{method} {path}"
        op = doc.get("paths", {}).get(PREFIX + path, {}).get(method.lower())
        if op is None:
            checks.append(_check(label, ["route: missing in the API"]))
            continue
        good = [r for code, r in op.get("responses", {}).items() if code.startswith("2")]
        schema = good[0].get("content", {}).get("application/json", {}).get("schema", {}) if good else {}
        problems = schema_diff.compare(expected[name], schema, doc, "response") if name in expected else [
            f"contract: {name} is not defined"]
        sent = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
        for body in bodies:
            problems += ["body: API reads none"] if sent is None else schema_diff.check_body(body, sent, doc, "body")
        checks.append(_check(label, dict.fromkeys(problems)))
    return checks


def _auth(routes: Any, app: Any, auditor: str) -> list[str]:
    problems = []
    for method, path, _, bodies in routes:
        real = PREFIX + path.replace("{channel}", "mail").replace("{job_id}", "job-1").replace("{ticket_id}", "t-1")
        body = bodies[0] if bodies else None
        for who, token in (("no token", None), ("a wrong token", "w" * 40)):
            if (got := status_of(app, method, real, token, body)) not in (401, 403):
                problems.append(f"{method} {path}: {who} got HTTP {got}")
        if method != "GET" and (got := status_of(app, method, real, auditor, body)) != 403:
            problems.append(f"{method} {path}: a read-only token got HTTP {got}")
        if method == "GET" and (got := status_of(app, method, real, auditor)) in (401, 403):
            problems.append(f"{method} {path}: a read-only token was refused with HTTP {got}")
    return problems


def _tokens() -> dict[str, str]:
    return {name: secrets.token_urlsafe(32) for name in
            ("CONTROL_API_TOKEN", "CONTROL_API_TOKEN_OPERATOR", "CONTROL_API_TOKEN_AUDITOR")}


def _extended_app(env: Mapping[str, str]) -> Any:
    from fastapi import FastAPI

    from ..control_bridge import ControlBridge
    from ..control_bridge.auth import AuthConfig
    from ..control_bridge.extended_router import create_extended_router
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(create_extended_router(ControlBridge(), AuthConfig.from_env(env)))
    return app


def _core_app(env: Mapping[str, str]) -> Any | None:
    try:
        from api.auth import AuthConfig
        from api.control_plane import create_app
    except ImportError:
        return None
    return create_app(auth=AuthConfig.from_env(env))


def _read(path: Path, code: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise CliError(code) from None


def _expected(contract_file: Path | None, pinned: Mapping[str, Any]) -> tuple[Mapping[str, Any], str, list[str]]:
    """The live contract.ts when there is one. The pinned copy must then be the same, or it is out of date."""
    path = contract_file or (CONTRACT_TS if CONTRACT_TS.is_file() else None)
    if path is None:
        return pinned["core"], "pinned copy", []
    live = ts_contract.parse(_read(path, "DASHBOARD_CONTRACT_UNREADABLE"))
    drift = [f"{r[2]}: differs from the pinned copy" for r in CORE if live.get(r[2]) != pinned["core"].get(r[2])]
    return live, "contract.ts", drift


def diagnose(*, openapi_file: Path | None = None, contract_file: Path | None = None, core_app: Any = None,
             extended_app: Any = None, tokens: Mapping[str, str] | None = None) -> dict[str, Any]:
    """core_app and extended_app must accept `tokens`; by default both are built here with throwaway ones."""
    env = tokens or _tokens()
    pinned = json.loads(_read(PINNED, "PINNED_CONTRACT_UNREADABLE"))
    expected, source, drift = _expected(contract_file, pinned)
    checks = [_check("pinned dashboard contract", drift)]
    feeds = extended_app or _extended_app(env)
    app, doc = core_app or (None if openapi_file else _core_app(env)), None
    if openapi_file:
        try:
            doc = json.loads(_read(openapi_file, "OPENAPI_UNREADABLE"))
        except ValueError:
            raise CliError("OPENAPI_UNREADABLE") from None
    elif app is not None:
        doc = app.openapi()
    if doc is None:
        checks.append(_check("core API", ["the api package is not here: merge it, or pass --openapi"]))
    else:
        checks += _routes(CORE, expected, doc)
        checks.append(_check("core API auth", _auth(CORE, app, env["CONTROL_API_TOKEN_AUDITOR"]) if app else [
            "not checked: a schema file cannot show how the API handles tokens"]))
    checks += _routes(EXTENDED, pinned["extended"], feeds.openapi())
    checks.append(_check("extended feeds auth", _auth(EXTENDED, feeds, env["CONTROL_API_TOKEN_AUDITOR"])))
    failed = [c for c in checks if not c["ok"]]
    return {"result": "FAIL" if failed else "PASS", "dashboard_contract": source, "passed": len(checks) - len(failed),
            "failed": len(failed), "checks": checks}
