"""Checks recorded worker answers against the read-only contract.

Evidence is a plain mapping such as {"POST /revalidate": 403}, recorded from the worker's own offline test run, plus the
digest of the source it was recorded from. Evidence from other source text proves nothing and is refused.
"""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .config_validator import Problem

ROUTES = ("/cache/overview", "/cache/gates", "/cache/ops")
PROTECTED = ("/revalidate", "/permit", "/suppression", "/kill-switch")
MUTATIONS = ("POST", "PUT", "PATCH", "DELETE")
SOURCES = ("src/index.ts", "src/guard.ts", "src/hardened.ts", "src/deploy-config.ts")

EXPECTED: dict[str, int] = {
    **{f"{method} {path}": 403 for path in PROTECTED for method in ("GET", *MUTATIONS)},
    **{f"{method} {path}": 405 for path in ROUTES for method in MUTATIONS},
    **{f"PUBLIC GET {path}": 403 for path in ROUTES},  # same request, but not through the internal host
}


def source_digest(files: Mapping[str, str]) -> str | None:
    """One digest over the worker's source files, or None if one is missing."""
    if any(name not in files for name in SOURCES):
        return None
    total = hashlib.sha256()
    for name in SOURCES:
        total.update(f"{name}\0{hashlib.sha256(files[name].encode()).hexdigest()}\n".encode())
    return total.hexdigest()


def contract_problems(evidence: Any, files: Mapping[str, str]) -> list[Problem]:
    if not isinstance(evidence, Mapping) or not isinstance(evidence.get("answers"), Mapping):
        return [Problem("CONTRACT_UNPROVEN")]
    digest = source_digest(files)
    if digest is None:
        return [Problem("WORKER_SOURCE_MISSING")]
    if evidence.get("source_sha256") != digest:
        return [Problem("CONTRACT_EVIDENCE_STALE")]
    answers, out = evidence["answers"], []
    for request, status in EXPECTED.items():
        given = answers.get(request)
        if given is None:
            out.append(Problem("CONTRACT_UNPROVEN", request))
        elif type(given) is not int or given != status:
            out.append(Problem("REVALIDATE_NOT_403" if request == "POST /revalidate" else "CONTRACT_BROKEN", request))
    return out
