"""The names and routes of the seven extra feeds, compared across the packages that repeat them.

Sources are read as text (JSON or syntax tree) and never imported, so a broken package cannot hide its own drift.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Callable

FEEDS = {  # name -> (method, route below /api/v1/control/extended)
    "channelValidation": ("GET", "/channel-validation"),
    "strikes": ("GET", "/strikes"),
    "gateMatrix": ("GET", "/gate-matrix"),
    "rateLimits": ("GET", "/rate-limits"),
    "watchdog": ("GET", "/watchdog"),
    "suppression": ("GET", "/suppression"),
    "reviewLink": ("POST", "/approvals/{ticket_id}/review-link"),
}
EXTRAS = {"status", "resolveResult"}  # served beside the feeds by PR #17, not feeds themselves
EXTRA_ROUTES = {("GET", "/status"), ("POST", "/reconciliation/{job_id}/resolve")}


def cli_contract(text: str) -> set:
    return set(json.loads(text)["extended"]) - EXTRAS


def pinned_contract(text: str) -> set:
    return set(json.loads(text))


def schema_map(text: str) -> set:
    """Keys of the module-level FEEDS = {...}."""
    for node in ast.parse(text).body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(t, ast.Name) and t.id == "FEEDS" for t in targets) and isinstance(node.value, ast.Dict):
            return {ast.literal_eval(key) for key in node.value.keys if key is not None}
    raise ValueError("no FEEDS table")


def router_routes(text: str) -> set:
    """(METHOD, path) of every @router.get / @router.post."""
    return {(d.func.attr.upper(), ast.literal_eval(d.args[0]))
            for fn in ast.walk(ast.parse(text)) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
            for d in fn.decorator_list if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
            and isinstance(d.func.value, ast.Name) and d.func.value.id == "router" and d.args} - EXTRA_ROUTES


SOURCES: dict[str, tuple[int, Callable[[str], set]]] = {
    "core_os/ops_cli/expected_contract.json": (17, cli_contract),
    "core_os/control_bridge/extended_router.py": (17, router_routes),
    "core_os/dashboard_contracts/bridge_contract.json": (22, pinned_contract),
    "core_os/dashboard_contracts/extended_schemas_live.py": (22, schema_map),
}


def compare(found: set, routes: bool = False) -> list[str]:
    wanted = set(FEEDS.values()) if routes else set(FEEDS)
    def name(item) -> str:
        return " ".join(item) if isinstance(item, tuple) else str(item)
    return sorted([f"missing: {name(x)}" for x in wanted - found] + [f"extra: {name(x)}" for x in found - wanted])


def review(root: Path) -> dict[str, dict]:
    """status OK, DRIFT, NOT_HERE or UNREADABLE for each source."""
    report = {}
    for path, (pr, read) in SOURCES.items():
        try:
            problems = compare(read((root / path).read_text(encoding="utf-8")), read is router_routes)
            state = "DRIFT" if problems else "OK"
        except FileNotFoundError:
            state, problems = "NOT_HERE", []
        except (OSError, ValueError, KeyError, TypeError, SyntaxError):
            state, problems = "UNREADABLE", []
        report[path] = {"pr": pr, "status": state, "problems": problems}
    return report
