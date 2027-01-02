"""AUDIT-1 track 5: the Go-Live env-var contract in docs/handoffs/audit_p1_micro_system_report.md is complete and exact.

Every variable name that Python (core_os/, api/, tools/) or a Worker / dashboard reads must be a row of the table, and
every row must still be read somewhere. A renamed or new variable fails here until the table says what it does.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "docs/handoffs/audit_p1_micro_system_report.md"
NAME = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
ENVISH = re.compile(r"(^|_)(env|environ|source|src)$", re.I)
CONST = re.compile(r"(_ENV|^ENV_[A-Z_]+|ENV_BY_ROLE|REQUIRED_ENV)$")
NOT_ENV = {"RETRY_EXHAUSTED"}  # a DLQ reason code read from a dict named env, not a variable
TS_DIRS = ("apps/eac-worker/src", "apps/kv-cache-worker/src", "apps/kv-cache-worker/scripts", "apps/dashboard/src")
TS_READ = re.compile(r"\benv\.([A-Z][A-Z0-9_]+)|process\.env\.([A-Z][A-Z0-9_]+)")


def _name(node: ast.AST) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def python_reads() -> set[str]:
    found: set[str] = set()
    for path in sorted(ROOT.glob("*/**/*.py")):
        rel = path.relative_to(ROOT).as_posix()
        if not rel.startswith(("core_os/", "api/", "tools/")):
            continue
        tree, consts = ast.parse(path.read_text(encoding="utf-8")), {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in (t for t in node.targets if isinstance(t, ast.Name)):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        consts[target.id] = node.value.value
                    if target.id == "ENV_PREFIX" and isinstance(node.value, ast.Constant):  # adapters: <PREFIX>_BASE_URL / _TOKEN
                        found |= {f"{node.value.value}_BASE_URL", f"{node.value.value}_TOKEN"}
                    elif CONST.search(target.id):
                        found |= {c.value for c in ast.walk(node.value)
                                  if isinstance(c, ast.Constant) and isinstance(c.value, str) and NAME.match(c.value)}

        def lit(a: ast.AST) -> str | None:
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                return a.value
            return consts.get(a.id) if isinstance(a, ast.Name) else None
        for node in ast.walk(tree):
            keys: list[str | None] = []
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "pop")
                    and node.args and ENVISH.search(_name(node.func.value))):
                keys = [lit(node.args[0])]
            elif isinstance(node, ast.Subscript) and ENVISH.search(_name(node.value)):
                keys = [lit(node.slice)]
            elif isinstance(node, ast.Call) and node.args and ENVISH.search(_name(node.args[0])):
                keys = [lit(a) for a in node.args[1:]]
            found |= {k for k in keys if k and NAME.match(k)}
    return found - NOT_ENV


def worker_reads() -> set[str]:
    found: set[str] = set()
    for folder in TS_DIRS:
        for path in (ROOT / folder).rglob("*"):
            if path.suffix in (".ts", ".tsx", ".mjs") and "node_modules" not in path.parts:
                found |= {a or b for a, b in TS_READ.findall(path.read_text(encoding="utf-8"))}
    return {n for n in found if NAME.match(n) or n in ("EAC", "PORT")}


def contract() -> list[str]:
    return re.findall(r"^\| `([A-Z][A-Z0-9_<>]*)` \|", REPORT.read_text(encoding="utf-8"), re.M)


def _pattern(row: str) -> re.Pattern[str]:
    return re.compile("^" + re.sub(r"<[A-Z]+>", "[A-Z0-9_]+", row) + "$")


def test_every_variable_read_in_code_is_in_the_contract():
    rows = [_pattern(r) for r in contract()]
    missing = sorted(n for n in python_reads() | worker_reads() if not any(p.match(n) for p in rows))
    assert missing == [], missing


def test_every_contract_row_is_still_read_somewhere():
    text = "\n".join(p.read_text(encoding="utf-8") for d in ("core_os", "api", "tools", "apps", "docs/dr_templates", "tests/e2e", ".github")
                     for p in (ROOT / d).rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".tsx", ".mjs", ".yml", ".toml")
                     and "node_modules" not in p.parts) + (ROOT / "tests/conftest.py").read_text(encoding="utf-8")
    stale = [r for r in contract() if re.sub(r"_?<[A-Z]+>.*$", "", r) not in text]
    assert stale == [], stale


def test_contract_rows_are_unique_and_hold_no_values():
    rows = contract()
    assert len(rows) == len(set(rows)) and len(rows) >= 50
    table = "\n".join(l for l in REPORT.read_text(encoding="utf-8").splitlines() if l.startswith("| `"))
    assert not re.search(r"(?i)(postgres(ql)?://|https://(?!<)|[A-Za-z0-9+/]{32,}={0,2})", table)
