"""The three blockers of the Master Shift as exact patches: dependencies, network rule, test fixtures.

Reads the tree, returns steps, writes nothing. A step is READY with a complete patch, DONE when nothing is left to do,
NOT_HERE when the branch that needs it is not merged yet, or BLOCKED with the reason.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from .fixture_rewrites import rewrite
from .plan_model import BLOCKED, DONE, NOT_HERE, READY, FileChange, Step
from .wire_targets import TARGETS, Target

RULES = "tools/check_pr_rules.py"
ROOT_REQ, API_REQ = "requirements.txt", "api/requirements.txt"
_REQ = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^#;]*?)\s*(?:#.*)?")
_EXCEPTIONS = re.compile(r"^IMPORT_EXCEPTIONS = (\{[^}]*\})[^\n]*", re.M)


def _read(root: Path, path: str) -> str | None:
    file = root / path
    return file.read_text(encoding="utf-8") if file.is_file() else None


def _requirements(text: str) -> dict[str, tuple[str, str]]:
    """normalized name -> (version part, whole line). An unreadable line raises ValueError."""
    out = {}
    for line in (x.strip() for x in text.splitlines()):
        if not line or line.startswith("#"):
            continue
        m = _REQ.fullmatch(line)
        if m is None:
            raise ValueError(line.split()[0][:40])
        out[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = ((m.group(2) or "") + m.group(3).replace(" ", ""), line)
    return out


def dependencies(root: Path) -> Step:
    step, api, base = "root-requirements", _read(root, API_REQ), _read(root, ROOT_REQ)
    if api is None or base is None:
        return Step(step, NOT_HERE if base is not None else BLOCKED, f"{API_REQ if base is not None else ROOT_REQ} is not here")
    try:
        have, need = _requirements(base), _requirements(api)
    except ValueError as exc:
        return Step(step, BLOCKED, "a requirement line cannot be read", problems=(f"unreadable: {exc}",))
    clash = tuple(f"{n}: {have[n][0] or 'any'} in the root file, {need[n][0] or 'any'} in the API" for n in need
                  if n in have and have[n][0] != need[n][0])
    if clash:
        return Step(step, BLOCKED, "the two files ask for different versions", problems=clash)
    missing = [need[n][1] for n in need if n not in have]
    if not missing:
        return Step(step, DONE, "the root file already has every API dependency")
    after = base + ("" if base.endswith("\n") or not base else "\n") + "\n".join(missing) + "\n"
    return Step(step, READY, f"adds {len(missing)} API dependencies", (FileChange(ROOT_REQ, ROOT_REQ, base, after),))


def _imports(source: str) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            found.add((node.module or "").split(".")[0])
    return found


def _forbidden(rules: str) -> set[str]:
    for node in ast.parse(rules).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "FORBIDDEN_IMPORTS":
            return set(ast.literal_eval(node.value))
    raise ValueError("FORBIDDEN_IMPORTS not found")


def _wire(root: Path, target: Target, forbidden: set[str]) -> tuple[list[FileChange], list[str]]:
    """The move and the test edits of one network client, or what is wrong with it."""
    source, moved = _read(root, target.source), _read(root, target.dest)
    if source is not None and moved is not None:
        return [], [f"{target.dest}: exists in both places"]
    code = moved if source is None else source
    extra = (_imports(code or "") & forbidden) - {"urllib"}
    if extra:
        return [], [f"{target.source}: also imports {', '.join(sorted(extra))}"]
    if source is None:
        return [], []
    changes, problems = [FileChange(target.source, target.dest, source, source)], []
    for path, edits in target.test_edits:
        before = after = _read(root, path) or ""
        for old, new in edits:
            if after.count(old) != 1:
                problems.append(f"{path}: expected text not found exactly once")
            after = after.replace(old, new, 1)
        changes.append(FileChange(path, path, before, after))
    return changes, problems


def network_rule(root: Path) -> Step:
    """One reviewed exception per client. Both clients change the same line, so they belong into one step."""
    step, rules = "network-rule-exceptions", _read(root, RULES)
    line = _EXCEPTIONS.search(rules) if rules else None
    if rules is None or line is None:
        return Step(step, BLOCKED, f"{RULES} does not have the expected IMPORT_EXCEPTIONS line")
    here = [t for t in TARGETS if (root / t.source).is_file() or (root / t.dest).is_file()]
    if not here:
        return Step(step, NOT_HERE, "no network client is waiting for an exception")
    try:
        allowed, forbidden = set(ast.literal_eval(line.group(1))), _forbidden(rules)
        found = [_wire(root, t, forbidden) for t in here]
    except (ValueError, SyntaxError) as exc:
        return Step(step, BLOCKED, "a file cannot be read as Python", problems=(type(exc).__name__,))
    problems = tuple(p for _, ps in found for p in ps)
    if problems:
        return Step(step, BLOCKED, "a client cannot be moved as planned", problems=problems)
    entries = sorted(allowed | {(t.dest, "urllib") for t in here})
    text = "IMPORT_EXCEPTIONS = {  # reviewed network clients, one file each\n" + "".join(
        f'    ("{f}", "{m}"),\n' for f, m in entries) + "}"
    after = rules[:line.start()] + text + rules[line.end():] if set(entries) != allowed else rules
    changes = [c for cs, _ in found for c in cs] + ([FileChange(RULES, RULES, rules, after)] if after != rules else [])
    if not changes:
        return Step(step, DONE, "every client is in place and has its exception")
    return Step(step, READY, "REVIEW NEEDED: loosens gate R12 for " + ", ".join(t.dest for t in here), tuple(changes))


def fixtures(root: Path) -> Step:
    """Tests that would fail the public hygiene gate because of a real-looking address."""
    step, changes, manual = "test-email-fixtures", [], []
    if not (root / "tests" / "hygiene").is_dir():
        return Step(step, NOT_HERE, "the hygiene gate is not merged yet")
    for file in sorted((root / "tests").rglob("*.py")):
        path, before = file.relative_to(root).as_posix(), file.read_text(encoding="utf-8")
        try:
            after, left = rewrite(before)
        except (SyntaxError, ValueError) as exc:
            manual.append(f"{path}: {type(exc).__name__}")
            continue
        manual += [f"{path}:{n}: address outside a plain string" for n in left]
        if after != before:
            changes.append(FileChange(path, path, before, after))
    if manual:
        return Step(step, BLOCKED, "some addresses need a person", tuple(changes), tuple(manual))
    if not changes:
        return Step(step, DONE, "no test holds a real-looking address")
    return Step(step, READY, f"splits literals in {len(changes)} test file(s), values unchanged", tuple(changes))


def build_plan(root: Path) -> list[Step]:
    return [dependencies(root), network_rule(root), fixtures(root)]
