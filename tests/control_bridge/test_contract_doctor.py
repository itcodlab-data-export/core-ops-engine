"""Contract doctor: passes when API and dashboard agree, fails on every kind of drift."""
from __future__ import annotations

import copy
import io
import json
from typing import Any, Literal

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import create_model

from core_os.control_bridge.auth import OPERATORS, READERS, AuthConfig
from core_os.control_bridge.errors import BridgeError
from core_os.ops_cli import contract_doctor as doctor
from core_os.ops_cli import ts_contract
from core_os.ops_cli.cli import main
from core_os.ops_cli.doctor_routes import CORE
from core_os.ops_cli.wire import PREFIX, CliError

from .support import ENV

PINNED = json.loads(doctor.PINNED.read_text())


def annotation(shape: Any, name: str) -> Any:
    if isinstance(shape, str):
        return {"string": str, "number": float, "boolean": bool, "true": Literal[True]}[shape]
    (kind, inner), = shape.items()
    if kind == "optional":
        return annotation(inner, name) | None
    if kind == "enum":
        return Literal[tuple(inner)]
    if kind == "list":
        return list[annotation(inner, name)]
    if kind == "map":
        return dict[str, annotation(inner, name)]
    return create_model(name, **{k: (annotation(v, f"{name}_{k}"), ...) for k, v in inner.items()})


def core_app(shapes=None, *, drop=None, open_route=None, all_roles=False, bodies=None):
    """An API built from the contract itself, so the only differences are the ones a test puts in."""
    shapes, auth, app = shapes or PINNED["core"], AuthConfig.from_env(ENV), FastAPI()

    @app.exception_handler(BridgeError)
    async def refused(_: Request, exc: BridgeError):
        return JSONResponse({}, status_code=exc.status)

    def add(method, path, name, samples):
        def guard(request: Request):
            if path != open_route:
                auth.authenticate(request.headers.get("authorization")).need(READERS if method == "GET" or all_roles else OPERATORS)
        keys = {k: v for s in samples for k, v in s.items()}
        fields = {k: (type(v), ...) if all(k in s for s in samples) else (type(v) | None, None) for k, v in keys.items()}
        body = create_model(f"Body_{name}", **{**fields, **(bodies or {}).get(name, {})}) if samples else None

        def answer(data=None):
            return JSONResponse({}, status_code=503)
        answer.__annotations__ = {"data": body} if body else {}
        if body is None:
            def answer():  # noqa: F811
                return JSONResponse({}, status_code=503)
        app.add_api_route(PREFIX + path, answer, methods=[method], dependencies=[Depends(guard)],
                          response_model=annotation(shapes[name], f"Reply_{name}"))
    for method, path, name, samples in CORE:
        if path != drop:
            add(method, path, name, samples)
    return app


def diagnose(app, **kw):
    result = doctor.diagnose(core_app=app, tokens=ENV, **kw)
    return result, [f"{c['name']} | {p}" for c in result["checks"] if not c["ok"] for p in c["problems"]]


def test_aligned_contract_passes():
    result, problems = diagnose(core_app())
    assert problems == [] and (result["result"], result["failed"]) == ("PASS", 0) and result["passed"] == 23


def drifted(path, value=None):
    shapes = copy.deepcopy(PINNED["core"])
    *parents, last = path
    node = shapes
    for step in parents:
        node = node[step]
    if value is None:
        del node[last]
    else:
        node[last] = value
    return shapes


@pytest.mark.parametrize("path,value,text", [
    (("overview", "object", "kill_switch", "object", "engaged"), None, "response.kill_switch.engaged: missing in the API"),
    (("overview", "object", "neon", "object", "budget_cu_hours"), "string", "does not send a number"),
    (("overview", "object", "neon", "object", "budget_cu_hours"), {"optional": "number"}, "may send null"),
    (("overview", "object", "kv_cache", "object", "read_only"), "boolean", "something other than true"),
    (("ops", "object", "backups", "list", "object", "status"), {"enum": ["OK", "FAILED", "UNKNOWN", "PARTIAL"]}, "dashboard refuses PARTIAL"),
    (("ops", "object", "backups", "list", "object", "status"), "string", "may send any text"),
    (("gates", "object", "rate_limits"), {"list": "number"}, "does not send a map"),
    (("gates", "object", "gates"), {"map": "number"}, "does not send a list"),
    (("resolveResult", "object", "audit"), "string", "does not send an object"),
])
def test_field_drift_fails(path, value, text):
    result, problems = diagnose(core_app(drifted(path, value)))
    assert result["result"] == "FAIL" and len(problems) == 1 and text in problems[0], problems


def test_harmless_differences_pass():
    shapes = copy.deepcopy(PINNED["core"])
    shapes["overview"]["object"]["new_field"] = "string"
    shapes["ops"]["object"]["backups"]["list"]["object"]["status"] = {"enum": ["OK"]}
    assert diagnose(core_app(shapes))[1] == []


def test_missing_route_and_auth_drift_fail():
    assert any("route: missing in the API" in p for p in diagnose(core_app(drop="/ops"))[1])
    _, problems = diagnose(core_app(open_route="/overview"))
    assert [p for p in problems if "no token got HTTP 503" in p and "GET /overview" in p]
    _, problems = diagnose(core_app(all_roles=True))
    assert len([p for p in problems if "read-only token got HTTP 503" in p]) == 5


def test_request_drift_fails():
    needs_more = {"killSwitchResult": {"ticket": (str, ...)}}
    assert any("API also needs ticket" in p for p in diagnose(core_app(bodies=needs_more))[1])
    other_words = {"pauseResult": {"action": (Literal["STOP", "RESUME"], ...)}}
    assert any("API refuses this value of action" in p for p in diagnose(core_app(bodies=other_words))[1])


def test_extended_feed_drift_fails():
    app = doctor._extended_app(ENV)
    schema = app.openapi()
    del schema["components"]["schemas"]["Watchdog"]["properties"]["heartbeat_age_s"]
    result, problems = diagnose(core_app(), extended_app=app)
    assert result["result"] == "FAIL" and any("heartbeat_age_s: missing in the API" in p for p in problems)


def test_schema_file_cannot_prove_auth(tmp_path):
    file = tmp_path / "openapi.json"
    file.write_text(json.dumps(core_app().openapi()))
    result = doctor.diagnose(openapi_file=file)
    assert [c["name"] for c in result["checks"] if not c["ok"]] == ["core API auth"]


# ---------------- contract.ts reader ----------------
TS = """
/** a comment with const x = 1 */
import { bool } from "./schema";
const audit = obj({ audit_id: str });  // trailing
const WORDS = ["A", "B"] as const;
export const overview = obj({
  state: oneOf("ON", "OFF"), when: opt(str), audit, all: list(oneOf(...WORDS)), sums: record(num), ro: literalTrue, ok: bool,
});
export type Overview = Infer<typeof overview>;
export const reasonOk = (v: string): boolean => v.length > 3;
"""


def test_reader_understands_the_helper_language():
    assert ts_contract.parse(TS)["overview"] == {"object": {
        "state": {"enum": ["OFF", "ON"]}, "when": {"optional": "string"}, "audit": {"object": {"audit_id": "string"}},
        "all": {"list": {"enum": ["A", "B"]}}, "sums": {"map": "number"}, "ro": "true", "ok": "boolean"}}


@pytest.mark.parametrize("line", ["const a = obj({ x: unknown });", "const a = merge(str);", "const a = obj({ x: str;", "const a = 5;",
                                  "const a = list(str, num);", "const a = oneOf();"])
def test_reader_refuses_what_it_does_not_know(line):
    with pytest.raises(CliError, match="DASHBOARD_CONTRACT_UNREADABLE"):
        ts_contract.parse(line)


def test_changed_dashboard_contract_is_reported(tmp_path):
    file = tmp_path / "contract.ts"
    file.write_text(TS)
    result, problems = diagnose(core_app(), contract_file=file)
    assert result["dashboard_contract"] == "contract.ts" and any("overview: differs from the pinned copy" in p for p in problems)


def test_command_line_exit_codes(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    file = tmp_path / "openapi.json"
    file.write_text(json.dumps(core_app().openapi()))
    assert main(["doctor", "--openapi", str(file)], out=out) == 1 and json.loads(out.getvalue())["result"] == "FAIL"
    file.write_text("{")
    assert main(["doctor", "--openapi", str(file)], err=err) == 1 and err.getvalue() == "error: OPENAPI_UNREADABLE\n"
