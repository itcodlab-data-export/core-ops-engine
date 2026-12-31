"""GO / NO_GO before a deploy. GO needs every check to have run and passed; anything missing is NO_GO."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .command_policy import command_problem, safe_commands
from .config_validator import Problem, parse, validate_consumer, validate_worker
from .contract_check import contract_problems

GO, NO_GO = "GO", "NO_GO"


@dataclass(frozen=True)
class PreflightInput:
    worker_config: str | None = None  # text of the rendered dist/wrangler.deploy.json
    worker_kind: str = "json"
    consumer_config: str | None = None  # text of the caller's Wrangler config
    consumer_kind: str = "json"
    worker_files: Mapping[str, str] | None = None  # path inside apps/kv-cache-worker -> text
    contract_evidence: Any = None
    command: str | Sequence[str] | None = None  # what the operator intends to run


@dataclass(frozen=True)
class PreflightReport:
    verdict: str
    checks: tuple[tuple[str, tuple[Problem, ...]], ...]
    commands: tuple[dict[str, object], ...]

    @property
    def reason_codes(self) -> list[str]:
        return sorted({p.code for _, problems in self.checks for p in problems})

    def to_json(self) -> str:
        return json.dumps({
            "verdict": self.verdict, "reason_codes": self.reason_codes,
            "checks": [{"check": name, "passed": not problems, "problems": [str(p) for p in problems]}
                       for name, problems in self.checks],
            "commands": list(self.commands),
        }, indent=2, sort_keys=True) + "\n"


def _worker_name(given: PreflightInput) -> str:
    config, _ = parse(given.worker_config or "", given.worker_kind)
    name = (config or {}).get("name")
    return name if isinstance(name, str) else ""


def preflight(given: PreflightInput) -> PreflightReport:
    if given.worker_config is None:
        worker = [Problem("WORKER_CONFIG_MISSING")]
    else:
        worker = validate_worker(given.worker_config, given.worker_kind)
    if given.consumer_config is None:
        consumer = [Problem("CONSUMER_CONFIG_MISSING")]
    else:
        consumer = validate_consumer(given.consumer_config, given.consumer_kind, _worker_name(given))
    contract = contract_problems(given.contract_evidence, given.worker_files or {})
    code = "COMMAND_MISSING" if given.command is None else command_problem(given.command)
    checks = (("worker_config", tuple(worker)), ("private_access", tuple(consumer)), ("route_contract", tuple(contract)),
              ("command", (Problem(code),) if code else ()))
    go = not any(problems for _, problems in checks)
    return PreflightReport(GO if go else NO_GO, checks, tuple(safe_commands()) if go else ())
