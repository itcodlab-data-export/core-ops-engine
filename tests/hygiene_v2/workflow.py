"""Reader for the YAML subset our workflow templates use (PyYAML is not a project dependency).

Maps, lists, `|` and `>-` blocks, flow lists and quoted strings; every scalar is a string.
Anything outside the subset raises, so an unreadable template can never pass as a checked one.
"""
from __future__ import annotations

import json
import re


class WorkflowError(ValueError):
    pass


_KEY = re.compile(r"([\w.-]+):(?:\s+(.*))?$")


def _scalar(text: str):
    text = re.sub(r"\s+#.*$", "", text).strip()
    if text.startswith("["):
        if not text.endswith("]"):
            raise WorkflowError(f"open list: {text}")
        return [_scalar(p) for p in text[1:-1].split(",") if p.strip()]
    if text.startswith('"'):
        return json.loads(text)
    if text[:1] in tuple("{&*!%@`'"):
        raise WorkflowError(f"unsupported value: {text}")
    return text


def parse(source: str) -> dict:
    lines = source.splitlines()
    if any("\t" in line for line in lines):
        raise WorkflowError("tab character")
    pos = 0

    def indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def peek() -> int:
        """Skip blanks and comments; indent of the next line, or -1 at the end."""
        nonlocal pos
        while pos < len(lines) and (not lines[pos].strip() or lines[pos].lstrip().startswith("#")):
            pos += 1
        return indent(lines[pos]) if pos < len(lines) else -1

    def block(parent: int, folded: bool) -> str:
        nonlocal pos
        body = []
        while pos < len(lines) and (not lines[pos].strip() or indent(lines[pos]) > parent):
            body.append(lines[pos])
            pos += 1
        width = min((indent(b) for b in body if b.strip()), default=0)
        text = [b[width:] for b in body]
        return " ".join(t for t in text if t) if folded else "\n".join(text).rstrip() + "\n"

    def value(raw: str | None, at: int):
        if raw in ("|", ">-"):
            return block(at, raw == ">-")
        if raw and not raw.startswith("#"):
            return _scalar(raw)
        nxt = peek()
        if nxt > at or (nxt == at and lines[pos].lstrip().startswith("- ")):
            return node(nxt)
        return None

    def node(at: int):
        nonlocal pos
        if lines[pos].lstrip().startswith("- "):
            items = []
            while peek() == at and lines[pos].lstrip().startswith("- "):
                rest = lines[pos][at + 2:]
                if _KEY.match(rest):
                    lines[pos] = " " * (at + 2) + rest
                    items.append(node(at + 2))
                else:
                    pos += 1
                    items.append(_scalar(rest))
            return items
        out: dict = {}
        while peek() == at:
            m = _KEY.match(lines[pos][at:])
            if not m:
                raise WorkflowError(f"line {pos + 1}: not a key")
            if m[1] in out:
                raise WorkflowError(f"line {pos + 1}: duplicate key {m[1]}")
            pos += 1
            out[m[1]] = value(m[2], at)
        return out

    doc = node(peek()) if peek() == 0 else None
    if not isinstance(doc, dict) or peek() != -1:
        raise WorkflowError(f"line {pos + 1}: bad indentation")
    return doc


def problems(source: str) -> list[str]:
    """Security and completeness rules for the public CI. Empty = good."""
    doc = parse(source)
    out: list[str] = []
    need = lambda ok, text: None if ok else out.append(text)  # noqa: E731
    jobs = doc.get("jobs") or {}
    triggers = doc.get("on") or {}
    need(isinstance(triggers, dict) and set(triggers) == {"pull_request", "push"}, "triggers must be pull_request and push")
    need(doc.get("permissions") == {"contents": "read"}, "top-level permissions must be contents: read only")
    need((doc.get("concurrency") or {}).get("cancel-in-progress") == "true", "cancel-in-progress must be true")
    need(not re.search(r"\$\{\{[^}]*\b(?:secrets|github\.token)\b", source), "no secrets or token in expressions")
    for name, job in jobs.items():
        steps = job.get("steps") or []
        need("permissions" not in job, f"{name}: a job may not change permissions")
        need("continue-on-error" not in job and not any("continue-on-error" in s for s in steps),
             f"{name}: continue-on-error hides failures")
        need(str(job.get("timeout-minutes", "")).isdigit(), f"{name}: timeout-minutes missing")
        need(job.get("runs-on") == "ubuntu-latest", f"{name}: hosted runner only")
        for step in steps:
            uses = step.get("uses")
            if uses:
                need(re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", uses), f"{name}: action not pinned to a commit")
                if uses.startswith("actions/checkout@"):
                    need((step.get("with") or {}).get("persist-credentials") == "false",
                         f"{name}: checkout must drop credentials")
            need("github.event" not in str(step.get("run", "")) and "head_ref" not in str(step.get("run", "")),
                 f"{name}: untrusted event text in a script")
    runs = {n: "\n".join(str(s.get("run", "")) for s in j.get("steps") or []) for n, j in jobs.items()}
    for job, command in (("hygiene", "pytest tests/hygiene_v2/"), ("hygiene", "tools/check_pr_rules.py"),
                         ("python", "pytest -q"), ("workers", "vitest run"), ("workers", "tsc --noEmit"),
                         ("workers", "assert_clean_junit.py"), ("dashboard", "npm run build"),
                         ("dashboard", "npm run typecheck"), ("dashboard", "npm test")):
        need(command in runs.get(job, ""), f"{job}: must run {command}")
    need(any((s.get("env") or {}).get("HYGIENE_PUBLIC_STRICT") == "1" for s in (jobs.get("hygiene") or {}).get("steps") or []),
         "hygiene: strict mode must be on")
    apps = (((jobs.get("workers") or {}).get("strategy") or {}).get("matrix") or {}).get("app")
    need(apps == ["eac-worker", "kv-cache-worker"], "workers: both workers must be in the matrix")
    need((jobs.get("dashboard") or {}).get("if") == "needs.dashboard-guard.outputs.present == 'true'",
         "dashboard: must depend on the guard output")
    gate = jobs.get("ci-gate") or {}
    need(gate.get("if") == "always()" and set(gate.get("needs") or []) == set(jobs) - {"ci-gate"},
         "ci-gate: must always run and need every other job")
    need('!= "success"' in runs.get("ci-gate", ""), "ci-gate: anything but success must fail")
    return out
