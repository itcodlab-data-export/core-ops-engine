from __future__ import annotations

import json

import pytest

from core_os.kv_deploy_guard import command_policy as cp
from core_os.kv_deploy_guard import config_validator as cv
from core_os.kv_deploy_guard import contract_check as cc
from core_os.kv_deploy_guard.deploy_preflight import PreflightInput, preflight

from .samples import KV_ID

GOOD = {"name": "ui-cache", "main": "../src/hardened.ts", "compatibility_date": "2025-09-01", "workers_dev": False,
        "preview_urls": False, "vars": {"KV_NAMESPACE_ID": KV_ID}, "kv_namespaces": [{"binding": "UI_CACHE", "id": KV_ID}]}
CONSUMER = {"name": "dashboard-api", "services": [{"binding": "CACHE", "service": "ui-cache"}]}
SOURCES = {name: f"// {name}" for name in cc.SOURCES}
TOML = f'''
name = "ui-cache"
main = "src/hardened.ts"
compatibility_date = "2025-09-01"
workers_dev = false
preview_urls = false
[vars]
KV_NAMESPACE_ID = "{KV_ID}"
[[kv_namespaces]]
binding = "UI_CACHE"
id = "{KV_ID}"
'''


def evidence(**answers):
    return {"source_sha256": cc.source_digest(SOURCES), "answers": {**cc.EXPECTED, **answers}}


def given(**changes) -> PreflightInput:
    base = dict(worker_config=json.dumps(GOOD), consumer_config=json.dumps(CONSUMER), worker_files=SOURCES,
                contract_evidence=evidence(), command=" ".join(cp.DEPLOY))
    return PreflightInput(**{**base, **changes})


def worker_codes(config=None, **changes) -> set[str]:
    return {p.code for p in cv.validate_worker(json.dumps({**GOOD, **changes} if config is None else config), "json")}


def test_good_config_in_both_formats():
    assert cv.validate_worker(json.dumps(GOOD), "json") == cv.validate_worker(TOML, "toml") == []


@pytest.mark.parametrize(("value", "code"), [
    (None, "KV_ID_MISSING"), ("", "KV_ID_MISSING"), ("   ", "KV_ID_MISSING"), ("REPLACE_ME", "KV_ID_PLACEHOLDER"),
    ("REPLACE_WITH_KV_NAMESPACE_ID", "KV_ID_PLACEHOLDER"), ("__KV_NAMESPACE_ID__", "KV_ID_PLACEHOLDER"),
    ("<your-id>", "KV_ID_PLACEHOLDER"), ("${KV_ID}", "KV_ID_PLACEHOLDER"), ("0" * 32, "KV_ID_PLACEHOLDER"),
    ("f" * 32, "KV_ID_PLACEHOLDER"), (KV_ID[:-1], "KV_ID_INVALID"), (KV_ID + "a", "KV_ID_INVALID"),
    (KV_ID.upper(), "KV_ID_INVALID"), ("g" + KV_ID[1:], "KV_ID_INVALID"), (KV_ID + "\n", "KV_ID_INVALID"),
    (12345, "KV_ID_INVALID"), ([KV_ID], "KV_ID_INVALID"),
])
def test_namespace_id(value, code):
    assert cv.namespace_id_code(value) == code
    assert code in worker_codes(vars={"KV_NAMESPACE_ID": value}, kv_namespaces=[{"binding": "UI_CACHE", "id": value}])


@pytest.mark.parametrize(("change", "code"), [
    ({"workers_dev": True}, "WORKERS_DEV_NOT_OFF"), ({"workers_dev": "false"}, "WORKERS_DEV_NOT_OFF"),
    ({"workers_dev": 0}, "WORKERS_DEV_NOT_OFF"), ({"preview_urls": True}, "PREVIEW_URLS_NOT_OFF"),
    ({"route": "cache.example/*"}, "PUBLIC_EXPOSURE"), ({"routes": []}, "PUBLIC_EXPOSURE"),
    ({"env": {"live": {"workers_dev": True}}}, "PUBLIC_EXPOSURE"), ({"custom_domain": True}, "PUBLIC_EXPOSURE"),
    ({"durable_objects": {}}, "KEY_NOT_ALLOWED"), ({"build": {"command": "x"}}, "KEY_NOT_ALLOWED"),
    ({"main": "src/index.ts"}, "ENTRY_UNGUARDED"), ({"main": "./src/index.ts"}, "ENTRY_UNGUARDED"),
    ({"main": "src/other.ts"}, "ENTRY_UNKNOWN"), ({"main": "evil/src/hardened.ts"}, "ENTRY_UNKNOWN"), ({"main": None}, "ENTRY_UNKNOWN"),
    ({"name": ""}, "NAME_INVALID"), ({"name": "A b"}, "NAME_INVALID"),
    ({"kv_namespaces": []}, "KV_BINDING_MISMATCH"), ({"kv_namespaces": GOOD["kv_namespaces"] * 2}, "KV_BINDING_MISMATCH"),
    ({"kv_namespaces": [{"binding": "AUTH", "id": KV_ID}]}, "KV_BINDING_MISMATCH"),
    ({"kv_namespaces": [{"binding": "UI_CACHE", "id": KV_ID, "preview_id": KV_ID}]}, "KV_BINDING_EXTRA_FIELD"),
    ({"kv_namespaces": [{"binding": "UI_CACHE", "id": "ab" * 16}]}, "KV_ID_DIFFERS"),
    ({"vars": {"KV_NAMESPACE_ID": KV_ID, "TOKEN": "x"}}, "VARS_MISMATCH"), ({"vars": None}, "VARS_MISMATCH"),
])
def test_unsafe_config(change, code):
    assert code in worker_codes(**change)


@pytest.mark.parametrize(("key", "code"), [
    ("workers_dev", "WORKERS_DEV_NOT_OFF"), ("preview_urls", "PREVIEW_URLS_NOT_OFF"), ("main", "ENTRY_UNKNOWN"),
    ("name", "NAME_INVALID"), ("vars", "VARS_MISMATCH"), ("kv_namespaces", "KV_BINDING_MISMATCH"),
])
def test_missing_key_is_not_assumed_safe(key, code):
    assert code in worker_codes({k: v for k, v in GOOD.items() if k != key})


@pytest.mark.parametrize(("text", "kind", "code"), [
    ("", "toml", "CONFIG_EMPTY"), ("{}", "json", "CONFIG_EMPTY"), ("[]", "json", "CONFIG_EMPTY"), ("", "json", "CONFIG_UNREADABLE"),
    ("a = ", "toml", "CONFIG_UNREADABLE"), ("a=1\na=2", "toml", "CONFIG_UNREADABLE"), (TOML, "yaml", "CONFIG_KIND_UNKNOWN"),
    ('{"workers_dev": false, "workers_dev": true}', "json", "CONFIG_UNREADABLE"),
])
def test_unreadable_config(text, kind, code):
    assert [p.code for p in cv.validate_worker(text, kind)] == [code]


def test_the_older_unguarded_config_is_refused():
    """Same shape as the first wrangler.toml of the cache worker."""
    text = 'name = "ui-cache"\nmain = "src/index.ts"\nworkers_dev = false\npreview_urls = false\n' \
           '[[kv_namespaces]]\nbinding = "UI_CACHE"\nid = "REPLACE_WITH_KV_NAMESPACE_ID"\n'
    assert {"ENTRY_UNGUARDED", "KV_ID_PLACEHOLDER", "VARS_MISMATCH"} <= {p.code for p in cv.validate_worker(text, "toml")}


@pytest.mark.parametrize("services", [
    None, [], {}, [{"binding": "C", "service": "other"}], [{"service": "ui-cache"}], [{"binding": "", "service": "ui-cache"}],
    CONSUMER["services"] * 2,
])
def test_caller_needs_exactly_one_service_binding(services):
    report = preflight(given(consumer_config=json.dumps({"name": "x", "services": services})))
    assert report.reason_codes == ["SERVICE_BINDING_MISSING"]


@pytest.mark.parametrize(("request_line", "status", "code"), [
    ("POST /revalidate", 200, "REVALIDATE_NOT_403"), ("POST /revalidate", 405, "REVALIDATE_NOT_403"),
    ("POST /revalidate", "403", "REVALIDATE_NOT_403"), ("POST /revalidate", None, "CONTRACT_UNPROVEN"),
    ("GET /permit", 404, "CONTRACT_BROKEN"), ("DELETE /cache/ops", 200, "CONTRACT_BROKEN"),
    ("PUBLIC GET /cache/overview", 200, "CONTRACT_BROKEN"),
])
def test_route_contract(request_line, status, code):
    assert preflight(given(contract_evidence=evidence(**{request_line: status}))).reason_codes == [code]


@pytest.mark.parametrize(("change", "code"), [
    ({"contract_evidence": None}, "CONTRACT_UNPROVEN"), ({"contract_evidence": {"answers": []}}, "CONTRACT_UNPROVEN"),
    ({"contract_evidence": {"answers": cc.EXPECTED}}, "CONTRACT_EVIDENCE_STALE"),
    ({"worker_files": {**SOURCES, "src/index.ts": "changed"}}, "CONTRACT_EVIDENCE_STALE"),
    ({"worker_files": {}}, "WORKER_SOURCE_MISSING"), ({"worker_files": None}, "WORKER_SOURCE_MISSING"),
    ({"worker_config": None}, "WORKER_CONFIG_MISSING"), ({"consumer_config": None}, "CONSUMER_CONFIG_MISSING"),
    ({"consumer_config": "{"}, "CONFIG_UNREADABLE"), ({"command": None}, "COMMAND_MISSING"),
    ({"command": "npm run deploy"}, "LEGACY_DEPLOY_COMMAND"),
])
def test_missing_or_bad_evidence_is_no_go(change, code):
    report = preflight(given(**change))
    assert report.verdict == "NO_GO" and code in report.reason_codes
    assert report.commands == (), "no command is offered on NO_GO"


@pytest.mark.parametrize(("command", "code"), [
    ("npm run deploy", "LEGACY_DEPLOY_COMMAND"), ("npm  run   deploy", "LEGACY_DEPLOY_COMMAND"),
    ("cd apps/kv-cache-worker && npm run deploy", "LEGACY_DEPLOY_COMMAND"), ("npm --prefix apps/x run deploy", "LEGACY_DEPLOY_COMMAND"),
    ("pnpm deploy", "LEGACY_DEPLOY_COMMAND"), ("yarn deploy", "LEGACY_DEPLOY_COMMAND"), ("/usr/bin/NPM run deploy", "LEGACY_DEPLOY_COMMAND"),
    ("bun run deploy:live", "LEGACY_DEPLOY_COMMAND"), (["npm", "run", "deploy"], "LEGACY_DEPLOY_COMMAND"),
    ("npx wrangler deploy", "UNGUARDED_WRANGLER_DEPLOY"), ("wrangler publish", "UNGUARDED_WRANGLER_DEPLOY"),
    ("npx wrangler deploy -c wrangler.toml", "UNGUARDED_WRANGLER_DEPLOY"),
    ("npx wrangler deploy -c dist/wrangler.deploy.json --route x", "UNGUARDED_WRANGLER_DEPLOY"),
    ("npx wrangler deploy -c dist/wrangler.deploy.json ; npm run deploy", "LEGACY_DEPLOY_COMMAND"),
    ("rm -rf x", "COMMAND_NOT_ALLOWED"), ("", "COMMAND_NOT_ALLOWED"), ("npx 'wrangler", "COMMAND_UNREADABLE"),
])
def test_other_commands_are_refused(command, code):
    assert cp.command_problem(command) == code


def test_go_offers_exactly_the_two_safe_commands():
    report = preflight(given())
    assert (report.verdict, report.reason_codes) == ("GO", [])
    assert [c["argv"] for c in report.commands] == [list(cp.RENDER), list(cp.DEPLOY)]
    assert all(cp.command_problem(c["argv"]) is None for c in report.commands)
    assert "npm" not in report.to_json()


def test_report_is_deterministic_and_never_shows_a_value():
    hidden = "very-private-value"
    bad = {**GOOD, "vars": {"KV_NAMESPACE_ID": KV_ID, hidden: hidden}, "name": hidden + "!", "a " + hidden: 1, "main": hidden}
    first, second = (preflight(given(worker_config=json.dumps(bad), command=f"npm run deploy --token {hidden}")).to_json()
                     for _ in range(2))
    assert first == second
    assert json.loads(first)["verdict"] == "NO_GO"
    assert hidden not in first and KV_ID not in first and KV_ID not in preflight(given()).to_json()


def test_the_worker_package_blocks_npm_run_deploy():
    import json as _json
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "apps" / "kv-cache-worker"
    script = _json.loads((root / "package.json").read_text(encoding="utf-8"))["scripts"]["deploy"]
    assert script == "node scripts/deploy-blocked.mjs"
    body = (root / "scripts" / "deploy-blocked.mjs").read_text(encoding="utf-8")
    assert "process.exit(1)" in body and "wrangler deploy" not in body.split("console.error")[1]
