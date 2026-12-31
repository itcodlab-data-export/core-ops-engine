"""What every pause gate has to answer, for all 108 combinations of facts. Checks an implementation from outside.

True, False and None (could not be read) are the only values. The single way through is "known and no obstacle".
"""
from __future__ import annotations

from itertools import product
from typing import Any, Callable, Iterator

FACTS = ("kill_switch", "job_known", "tenant_known", "channel_paused", "evidence_conflict")
CLEAR = {"kill_switch": False, "job_known": True, "tenant_known": True, "channel_paused": False, "evidence_conflict": False}
_CODES = {  # in the order of precedence: system, job, tenant, channel, account
    "kill_switch": {True: "KILL_SWITCH_ON", None: "KILL_SWITCH_UNKNOWN"},
    "job_known": {False: "JOB_UNKNOWN"},
    "tenant_known": {False: "TENANT_UNKNOWN"},
    "channel_paused": {True: "CHANNEL_PAUSED", None: "CHANNEL_STATE_UNKNOWN"},
    "evidence_conflict": {True: "RECONCILIATION_MISMATCH", None: "RECONCILIATION_UNKNOWN"}}


def cases() -> Iterator[dict[str, bool | None]]:
    three, two = (True, False, None), (True, False)
    for values in product(three, two, two, three, three):
        yield dict(zip(FACTS, values))


def expected(facts: dict[str, bool | None]) -> tuple[bool, str]:
    for name in FACTS:
        if facts[name] is not CLEAR[name]:
            return False, _CODES[name][facts[name]]
    return True, "PAUSE_GATE_CLEAR"


def conformance(evaluate: Callable[[Any], Any], make: Callable[..., Any]) -> list[str]:
    """Runs `evaluate(make(**facts))` for every case. An exception or a truthy non-True answer is a mismatch."""
    problems = []
    for facts in cases():
        allowed, code = expected(facts)
        label = ",".join(f"{k}={facts[k]}" for k in FACTS)
        try:
            answer = evaluate(make(**facts))
            got = (answer.allowed, answer.code)
        except Exception as exc:  # noqa: BLE001 - a crash is a finding, not a pass
            problems.append(f"{label}: raised {type(exc).__name__}")
            continue
        if got[0] is not allowed or got[1] != code:
            problems.append(f"{label}: {got[0]}/{got[1]}, expected {allowed}/{code}")
    return problems
