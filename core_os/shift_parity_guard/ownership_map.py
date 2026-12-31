"""Who provides what after the Master Shift. One owner per surface; a second provider is refused.

Decision of record: the nine service slots of the control API stay with C2's package, the extra feeds and the CLI
stay with PR #17, and the dashboard's feed routes are wired at the Master Shift together with PR #13.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .feed_parity import FEEDS

C2, BRIDGE, CLI = "core_os.db_repositories", "core_os.control_bridge.extended_router", "core_os.ops_cli"
PAUSE, DASHBOARD = "core_os.pause_enforcement", "apps/dashboard/src/lib/proxy.ts"
SLOTS = ("overview", "kill_switch", "sync_push", "gate_policy", "gate_state", "reconciliation", "approvals", "channels", "ops")


@dataclass(frozen=True)
class Surface:
    name: str
    owner: str
    pr: int
    when: str = "SHIFT"  # or WITH_DASHBOARD: wired at the shift, only together with PR #13


SURFACES = {s.name: s for s in (
    *(Surface(f"slot:{name}", C2, 20) for name in SLOTS),
    *(Surface(f"feed:{name}", BRIDGE, 17) for name in FEEDS),
    Surface("cli", CLI, 17),
    Surface("sender:pause", PAUSE, 22),
    *(Surface(f"dashboard:{name}", DASHBOARD, 13, "WITH_DASHBOARD") for name in FEEDS))}

# Working code that must not be mounted, because its surface already has an owner above.
NOT_MOUNTED = {
    "core_os.control_bridge.c2_ports": "second provider of the nine slots; keeps the kill switch in the outbox only",
    "core_os.extended_telemetry.feeds": "second provider of the seven feeds; use its validate_channel as a port of PR #17",
}


def _inside(module: str, owner: str) -> bool:
    return module == owner or module.startswith(owner + ".")


def check(mounts: Iterable[tuple[str, str]], dashboard_merged: bool = False) -> list[str]:
    """`mounts` holds (surface, module) pairs as they are wired. Returns every problem, sorted; empty = as decided."""
    seen: dict[str, list[str]] = {}
    for name, module in mounts:
        seen.setdefault(name, []).append(module)
    problems = [f"UNKNOWN_SURFACE {name}" for name in seen if name not in SURFACES]
    for name, surface in SURFACES.items():
        modules = seen.get(name, [])
        deferred = surface.when == "WITH_DASHBOARD" and dashboard_merged is not True
        if deferred and modules:
            problems.append(f"TOO_EARLY {name}: PR #{surface.pr} is not merged")
        elif not modules and not deferred:
            problems.append(f"MISSING {name}")
        if len(modules) > 1:
            problems.append(f"DUPLICATE {name}: {len(modules)} providers")
        for module in modules:
            if any(_inside(module, retired) for retired in NOT_MOUNTED):
                problems.append(f"NOT_TO_BE_MOUNTED {name}: {module}")
            elif not _inside(module, surface.owner):
                problems.append(f"WRONG_OWNER {name}: {module}")
    return sorted(set(problems))


def decided(dashboard_merged: bool = False) -> list[tuple[str, str]]:
    """The mounts exactly as decided."""
    return [(s.name, s.owner) for s in SURFACES.values() if dashboard_merged or s.when == "SHIFT"]
