"""Feeds 3 and 4: what every gate layer decided, and how much of every rate limit is used."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from .. import safety_guard as guard
from .. import shield

CD_IDS = tuple(f"CD-{n:02d}" for n in range(1, 11))
WINDOWS = ("hourly", "daily", "weekly", "pending")


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("a count must be a whole number from 0")
    return value


def _ran(layer: guard.Layer, run: Mapping[str, Any]) -> bool:
    """An unknown stage raises KeyError: the feed then says its data is unusable instead of guessing."""
    return "REGISTRY" not in run["blocked"] and layer.gate in shield.STAGE_GATES[run["stage"]] and layer.applies_to(run["lane"])


def _layer(layer: guard.Layer, runs: list[Mapping[str, Any]]) -> dict[str, Any]:
    mine = [r for r in runs if _ran(layer, r)]
    blocked = [r for r in mine if layer.layer_id in r["blocked"]]
    last = mine[-1] if mine else None
    hit = last is not None and layer.layer_id in last["blocked"]
    return {"layer_id": layer.layer_id, "name": layer.name, "status": layer.status, "passed": len(mine) - len(blocked),
            "blocked": len(blocked), "last_result": None if last is None else "BLOCK" if hit else "PASS",
            "last_reason": last["blocked"][layer.layer_id] if hit else None, "last_evaluated_at": last["at"] if last else None}


def deliverability(checks: Mapping[str, Mapping[str, Any]] | None) -> dict[str, Any]:
    """checks: check_id -> {name, passed, checked_at}. None = the runner is not wired."""
    known = checks or {}
    return {"connected": checks is not None, "code": None if checks is not None else "NOT_CONNECTED", "checks": [
        {"check_id": i, "name": known[i]["name"] if i in known else None,
         "result": "UNKNOWN" if i not in known else "PASS" if known[i]["passed"] is True else "FAIL",
         "checked_at": known[i]["checked_at"] if i in known else None} for i in CD_IDS]}


def gate_matrix(runs: Iterable[Mapping[str, Any]], window_hours: int,
                checks: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """runs, oldest first: {stage, lane, blocked: {layer: reason}, at}. One row per shield evaluation."""
    rows = list(runs)
    if any(a["at"] > b["at"] for a, b in zip(rows, rows[1:])):
        raise ValueError("evaluations must be sorted by time")
    errors = sum("REGISTRY" in r["blocked"] for r in rows)
    return {"window_hours": window_hours, "evaluations": len(rows) - errors, "registry_errors": errors,
            "gates": [{"gate": g, "layers": [_layer(x, rows) for x in guard.LAYERS.values() if x.gate == g]} for g in (1, 2, 3, 4)],
            "deliverability": deliverability(checks)}


def rate_limits(rows: Iterable[Mapping[str, Any]], next_cursor: str | None = None) -> dict[str, Any]:
    """rows: account_ref, channel and one count per window. pending = unanswered sends of the last 21 days."""
    out = []
    for r in rows:
        lane = guard.MAIL if r["channel"] == "mail" else guard.SOCIAL
        used = {w: _count(r[w]) for w in WINDOWS}
        if not used["hourly"] <= used["daily"] <= used["weekly"]:
            raise ValueError("a longer window cannot hold fewer sends")
        ceiling = {w: guard.CEILINGS["pending" if w == "pending" else f"{lane}_{w}"] for w in WINDOWS}
        out.append({"account_ref": r["account_ref"], "channel": r["channel"], "windows": [
            {"window": w, "used": used[w], "ceiling": ceiling[w], "percent": round(used[w] * 100 / ceiling[w], 1),
             "at_limit": used[w] >= ceiling[w]} for w in WINDOWS]})
    return {"accounts": out, "next_cursor": next_cursor}
