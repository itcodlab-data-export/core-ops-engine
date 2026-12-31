"""Do control_bridge, extended_telemetry and the dashboard still mean the same thing? Every difference is named.

Compared with the contract in this package:
  control_bridge      its response models when they are here, always its pinned contract (bridge_contract.json)
  ops_cli             the copy that the contract doctor uses, when it is here
  extended_telemetry  real answers of all seven feeds, connected and not connected
  dashboard           whether its server passes the extended routes on, when it is here
Result: PASS, FAIL for a real difference, INCOMPLETE when a side is not here. Only PASS exits with 0.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping

from pydantic import BaseModel, ValidationError

from .extended_schemas import ADDITIONS
from .extended_schemas_live import FEEDS, validate
from .shapes import diff, shape_of

ROOT = Path(__file__).resolve().parent.parent.parent
PINNED = Path(__file__).with_name("bridge_contract.json")
OPS_CLI = ROOT / "core_os" / "ops_cli" / "expected_contract.json"
DASHBOARD_PROXY = ROOT / "apps" / "dashboard" / "src" / "lib" / "proxy.ts"
ROUTES = ("channel-validation", "strikes", "gate-matrix", "rate-limits", "watchdog", "suppression", "review-link")
OK, DRIFT, MISSING = "OK", "DRIFT", "NOT_HERE"


def _part(name: str, problems: list[str] | None) -> dict[str, Any]:
    """None = that side is not in this checkout."""
    return {"name": name, "status": MISSING if problems is None else DRIFT if problems else OK, "problems": problems or []}


def contract_shapes() -> dict[str, Any]:
    return {name: shape_of(model) for name, model in FEEDS.items()}


def against(theirs: Mapping[str, Any]) -> list[str]:
    ours = contract_shapes()
    out = [f"{n}: missing on the other side" for n in ours if n not in theirs]
    return out + [p for n in ours if n in theirs for p in diff(ours[n], theirs[n], n, ADDITIONS)]


def _json(path: Path, pick: Callable[[Any], Any]) -> list[str] | None:
    if not path.is_file():
        return None
    try:
        return against(pick(json.loads(path.read_text(encoding="utf-8"))))
    except (ValueError, KeyError, TypeError, AttributeError):
        return [f"{path.name}: unreadable"]


def bridge_models() -> dict[str, type[BaseModel]] | None:
    try:
        from ..control_bridge import models as m
        from ..control_bridge import models_feeds as f
    except ImportError:
        return None
    return {"channelValidation": m.Envelope[m.ChannelValidation], "strikes": m.Envelope[m.StrikeLadder],
            "gateMatrix": m.Envelope[f.GateMatrix], "rateLimits": m.Envelope[f.RateLimits], "watchdog": m.Envelope[f.Watchdog],
            "suppression": m.Envelope[f.SuppressionPage], "reviewLink": m.Envelope[m.ReviewLinkData]}


def answers(payloads: Mapping[str, Any]) -> list[str]:
    """Real feed answers against the contract. The problem names the field, never the value."""
    out = [f"{n}: no answer to check" for n in FEEDS if n not in payloads]
    for name in (n for n in FEEDS if n in payloads):
        try:
            validate(name, payloads[name])
        except ValidationError as exc:
            out += [f"{name}.{'.'.join(map(str, e['loc']))}: {e['type']}" for e in exc.errors(include_input=False)]
    return out


def dashboard_routes(path: Path) -> list[str] | None:
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    return [f"route not passed on: extended/{r}" for r in ROUTES if "extended" not in text or r not in text]


def check(payloads: Mapping[str, Mapping[str, Any]], *, models: Mapping[str, type[BaseModel]] | None = None,
          ops_cli: Path = OPS_CLI, dashboard: Path = DASHBOARD_PROXY, pinned: Path = PINNED) -> dict[str, Any]:
    """payloads: label -> {feed name: answer}, for example {"connected": {...}, "not connected": {...}}."""
    live = models or bridge_models()
    parts = [_part("control_bridge pinned contract", _json(pinned, lambda d: d) or ([] if pinned.is_file() else ["file missing"])),
             _part("control_bridge models", None if live is None else against({n: shape_of(m) for n, m in live.items()})),
             _part("ops_cli contract", _json(ops_cli, lambda d: d["extended"])),
             _part("dashboard routes", dashboard_routes(dashboard))]
    parts += [_part(f"extended_telemetry {label}", answers(found)) for label, found in payloads.items()]
    if not payloads:
        parts.append(_part("extended_telemetry", None))
    states = {p["status"] for p in parts}
    return {"result": "FAIL" if DRIFT in states else "INCOMPLETE" if MISSING in states else "PASS", "parts": parts}
