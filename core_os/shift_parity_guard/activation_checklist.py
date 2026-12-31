"""The order in which the system may go live. Turning the kill switch off is the last step and happens once.

Every fact defaults to unknown, and unknown blocks. The checklist only answers; it never switches anything.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Mapping

TENANT = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
SHA = re.compile(r"[0-9a-f]{40}")
CI_JOBS = ("python (pytest, real Postgres)", "eac-worker (vitest + tsc)")
SKIP_MARKS = ("[skip " + "ci]", "[ci skip]", "[no ci]", "[skip actions]", "[actions skip]")  # GitHub honours all five
NETWORK_CLIENTS = ("operator CLI", "backup storage")


@dataclass(frozen=True)
class CiRun:
    sha: str
    conclusions: Mapping[str, str]
    not_run: int | None = None  # skipped + xfailed tests of all jobs


@dataclass(frozen=True)
class Facts:
    hygiene_open: int | None = None
    network: Mapping[str, str] = field(default_factory=dict)       # client -> network_audit status
    ownership_problems: int | None = None
    feed_drift: int | None = None
    merged_sha: str | None = None                                  # head of main after the last merge
    merge_message: str | None = None                               # its full commit message
    ci: CiRun | None = None
    active_branches: frozenset[str] | None = None                  # every branch that has jobs or accounts
    tenant_rows: tuple[tuple[str, str], ...] | None = None         # rows of tenant_branches
    switch_history: tuple[bool, ...] | None = None                 # every recorded state, oldest first; True = on


@dataclass(frozen=True)
class Step:
    name: str
    status: str  # DONE, BLOCKED, or READY (kill switch only: everything before it is done)
    problems: tuple[str, ...] = ()


def _zero(value: int | None, unknown: str, some: str) -> list[str]:
    if type(value) is not int or value < 0:
        return [unknown]
    return [some] if value else []


def _network(f: Facts) -> list[str]:
    return [f"NOT_APPROVED {c}" for c in NETWORK_CLIENTS if f.network.get(c) != "APPROVED"]


def _ci(f: Facts) -> list[str]:
    if not isinstance(f.merged_sha, str) or not SHA.fullmatch(f.merged_sha):
        return ["MERGED_SHA_UNKNOWN"]
    problems = []
    if f.merge_message is None:
        problems.append("MERGE_MESSAGE_UNKNOWN")
    elif any(mark in f.merge_message.lower() for mark in SKIP_MARKS) or re.search(r"(?mi)^skip-checks:\s*true", f.merge_message):
        problems.append("CI_SKIP_MARK_IN_MERGE_MESSAGE")
    if f.ci is None:
        return [*problems, "CI_NOT_RUN"]
    if f.ci.sha != f.merged_sha:
        problems.append("CI_RAN_ON_ANOTHER_COMMIT")
    problems += [f"CI_JOB_NOT_GREEN {job}" for job in CI_JOBS if f.ci.conclusions.get(job) != "success"]
    problems += [f"CI_JOB_NOT_GREEN {job}" for job, end in sorted(f.ci.conclusions.items()) if job not in CI_JOBS and end != "success"]
    return problems + _zero(f.ci.not_run, "CI_SKIPS_UNKNOWN", "CI_HAS_SKIPPED_TESTS")


def _tenants(f: Facts) -> list[str]:
    if not f.active_branches or f.tenant_rows is None:
        return ["BRANCHES_OR_TENANTS_UNKNOWN"]
    problems = []
    for branch in sorted(f.active_branches):
        owners = [tenant for name, tenant in f.tenant_rows if name == branch]
        if len(owners) != 1:
            problems.append(f"{'NO_TENANT' if not owners else 'SEVERAL_TENANTS'} {branch}")
        elif not TENANT.fullmatch(owners[0]):
            problems.append(f"TENANT_NAME_INVALID {branch}")
    return problems


def _switch(f: Facts, before_done: bool) -> tuple[str, list[str]]:
    history = f.switch_history
    if history is None or any(type(state) is not bool for state in history):
        return "BLOCKED", ["SWITCH_HISTORY_UNKNOWN"]
    offs = history.count(False)
    if offs > 1:
        return "BLOCKED", ["MORE_THAN_ONE_OFF"]
    if offs and history[-1]:
        return "BLOCKED", ["SWITCHED_ON_AGAIN"]  # somebody stopped the system: a person decides, not a checklist
    if not before_done:
        return "BLOCKED", ["OFF_BEFORE_THE_OTHER_STEPS" if offs else "EARLIER_STEPS_OPEN"]
    return ("DONE" if offs else "READY"), []


def evaluate(f: Facts) -> list[Step]:
    found = {
        "HYGIENE_CLEAN": _zero(f.hygiene_open, "HYGIENE_UNKNOWN", "HYGIENE_FINDINGS_OPEN"),
        "NETWORK_CLIENTS_APPROVED": _network(f),
        "ONE_OWNER_PER_SURFACE": _zero(f.ownership_problems, "OWNERSHIP_UNKNOWN", "OWNERSHIP_PROBLEMS"),
        "SEVEN_FEEDS_AGREE": _zero(f.feed_drift, "FEEDS_UNKNOWN", "FEED_DRIFT"),
        "FULL_CI_ON_MERGED_MAIN": _ci(f),
        "EVERY_BRANCH_HAS_ONE_TENANT": _tenants(f)}
    steps = [Step(name, "BLOCKED" if problems else "DONE", tuple(problems)) for name, problems in found.items()]
    state, problems = _switch(f, all(s.status == "DONE" for s in steps))
    return [*steps, Step("KILL_SWITCH_OFF_ONCE", state, tuple(problems))]


def may_switch_off(f: Facts) -> bool:
    return evaluate(f)[-1].status == "READY"
