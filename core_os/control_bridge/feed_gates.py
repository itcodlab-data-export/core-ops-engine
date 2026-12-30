"""Feed 3: how often each shield layer passed and blocked, and how it answered last. Plus CD-01..CD-10.

Counts come from shield_evaluations, which stores only the layers that blocked. A layer was run when its gate
belongs to the stage (shield.STAGE_GATES) and it applies to the job's lane, so passed = run - blocked.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from .. import safety_guard as guard
from .. import shield
from ..db import Database
from .ports import CheckReading, Reading

CD_IDS = tuple(f"CD-{n:02d}" for n in range(1, 11))
MAX_HOURS = 24 * 30

_BASE = """
WITH ev AS (
    SELECT s.evaluation_id, s.stage, s.blocked_json, s.evaluated_at,
           COALESCE(j.platform = 'mail' AND j.channel = 'mail', FALSE) AS is_mail
      FROM shield_evaluations s LEFT JOIN mbc_jobs j ON j.job_id = s.job_id
     WHERE s.evaluated_at > now() - make_interval(hours => %s)
)
"""
_RUNS = _BASE + ("SELECT stage, is_mail, count(*) AS n, max(evaluation_id) AS last_id, max(evaluated_at) AS last_at "
                 "FROM ev WHERE NOT blocked_json ? 'REGISTRY' GROUP BY stage, is_mail")
_BLOCKS = _BASE + ("SELECT b.key AS layer_id, count(*) AS n, max(ev.evaluation_id) AS last_id, "
                   "(array_agg(b.value ORDER BY ev.evaluation_id DESC))[1] AS reason "
                   "FROM ev, jsonb_each_text(ev.blocked_json) b GROUP BY b.key")


def _layer(layer: guard.Layer, runs: list[dict[str, Any]], block: dict[str, Any] | None) -> dict[str, Any]:
    mine = [r for r in runs if layer.gate in shield.STAGE_GATES[r["stage"]]
            and layer.applies_to(guard.MAIL if r["is_mail"] else guard.SOCIAL)]
    total, last_id = sum(r["n"] for r in mine), max((r["last_id"] for r in mine), default=None)
    blocked = block["n"] if block else 0
    last = None if last_id is None else "BLOCK" if block and block["last_id"] == last_id else "PASS"
    return {"layer_id": layer.layer_id, "name": layer.name, "status": layer.status, "passed": max(0, total - blocked),
            "blocked": blocked, "last_result": last, "last_reason": block["reason"] if last == "BLOCK" else None,
            "last_evaluated_at": max((r["last_at"] for r in mine), default=None)}


def deliverability(checks: Reading) -> dict[str, Any]:
    found: dict[str, CheckReading] = {c.check_id: c for c in checks.value or ()}
    return {"connected": checks.connected, "code": checks.code, "checks": [
        {"check_id": i, "name": found[i].name if i in found else None,
         "result": ("PASS" if found[i].passed is True else "FAIL") if i in found else "UNKNOWN",
         "checked_at": found[i].checked_at if i in found else None} for i in CD_IDS]}


def read(db: Database, hours: int, checks: Reading) -> dict[str, Any]:
    with db.session() as conn:
        runs = conn.execute(_RUNS, (hours,)).fetchall()
        blocks = {r["layer_id"]: r for r in conn.execute(_BLOCKS, (hours,)).fetchall()}
    gates = defaultdict(list)
    for layer in guard.LAYERS.values():
        gates[layer.gate].append(_layer(layer, runs, blocks.get(layer.layer_id)))
    return {"window_hours": hours, "evaluations": sum(r["n"] for r in runs),
            "registry_errors": blocks["REGISTRY"]["n"] if "REGISTRY" in blocks else 0,
            "gates": [{"gate": n, "layers": gates[n]} for n in sorted(gates)],
            "deliverability": deliverability(checks)}
