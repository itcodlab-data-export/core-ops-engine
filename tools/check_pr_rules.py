#!/usr/bin/env python3
"""PR gate for core-ops-engine. Exit 0 = all rules pass, 1 = at least one violation.

Rules
 R1  memory kit present; CLAUDE.md < 60 lines, STATE.md < 80 lines
 R2  STATE.md holds no commit SHA (no circular SHA)
 R3  no secrets / credentials / .env files tracked
 R4  migrations are forward-only and double-apply safe
 R5  no skipped / xfail / only / todo tests (Python and TypeScript)
 R6  every UPDATE of mbc_jobs in core_os/ is fenced (fencing_token in the statement)
 R7  the outbound side effect (provider .send) lives only in core_os/upe.py
 R8  required CI workflow and EAC worker config exist; EAC has no KV auth binding
 R9  contracts/safety_lock.json matches the SHA-256 of every locked safety file
 R10 safety ceilings and the protective / declined split equal the values pinned here
 R11 UPE runs the shield in authorize and dispatch, obeys its verdict, and only then calls provider.send
 R12 no Python module bypasses UPE: no other .send, no network, process or dynamic-code route, no edit of the check
     table, and no module replaces a part of the gate at run time
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", ".wrangler", "dist"}

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}"), "GitHub fine-grained token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key"),
    (re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{20,}"), "Slack token"),
    (re.compile(r"\bsk-(?:live|proj|ant)-[A-Za-z0-9_\-]{20,}"), "API secret key"),
    (re.compile(r"postgres(?:ql)?://[^\s:/@]+:[^\s@]{6,}@(?!127\.0\.0\.1|localhost)"), "DB URL with password"),
    (re.compile(r"(?i)\b(ROOT_MASTER_KEY_V\d+|BACKUP_MASTER_KEY|EAC_SYNC_TOKEN|EAC_REVALIDATE_TOKEN)\s*[=:]\s*['\"]?"
                r"(?!test-)[A-Za-z0-9+/_\-]{24,}={0,2}"), "hard-coded key value"),
]
SKIP_TEST_PATTERNS = [
    re.compile(r"pytest\.mark\.(skip|skipif|xfail)\b"),
    re.compile(r"pytest\.(skip|xfail|importorskip)\("),
    re.compile(r"\b(it|test|describe)\.(skip|only|todo)\("),
    re.compile(r"\b(xit|xdescribe|fit|fdescribe)\("),
]

LOCKED_FILES = {"core_os/safety_guard.py", "core_os/shield.py", "core_os/upe.py"}
PINNED_CEILINGS = {
    "mail_hourly": 10, "mail_daily": 40, "mail_weekly": 200,
    "social_hourly": 3, "social_daily": 15, "social_weekly": 100,
    "pending": 300, "pending_days": 21, "api_slots": 10, "browser_slots": 2, "account_lease_s": 600,
    "strike_1_hours": 72, "strike_2_hours": 336, "strike_window_days": 14, "strikes_to_retire": 3,
    "canary_strikes_to_freeze": 2, "canary_window_hours": 48, "session_max_age_days": 30,
    "min_trust_score": 20, "min_sample": 20, "min_delivery_pct": 50, "max_mail_reject_pct": 5,
    "min_social_accept_pct": 20, "backoff_latency_ratio": 2, "backoff_cut_pct": 50,
}
PINNED_RAMP = ((2, 0), (7, 2), (14, 5))
PINNED_PROTECTIVE = {f"SH-{n:02d}" for n in (12, 13, 15, 19, 20, 21, 22, 23, 24, 25, 26, 32, 36, 37, 46, 47, 48,
                                             49, 50, 52)}
FORBIDDEN_IMPORTS = {"smtplib", "imaplib", "socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx",
                     "aiohttp", "curl_cffi", "selenium", "playwright", "patchright", "camoufox", "instagrapi",
                     "twikit", "subprocess", "importlib", "ftplib", "poplib", "nntplib", "telnetlib", "xmlrpc",
                     "socketserver", "asyncore", "asynchat", "websocket", "websockets", "pycurl", "httplib2", "paramiko",
                     "asyncssh", "aiosmtplib", "boto3", "botocore", "grpc", "pyppeteer", "ctypes", "cffi",
                     "multiprocessing", "pty", "webbrowser", "runpy", "builtins"}
# asyncio reaches the network and processes without one of the imports above
FORBIDDEN_ATTRS = {"open_connection", "open_unix_connection", "create_connection", "create_unix_connection",
                   "create_datagram_endpoint", "sock_connect", "create_subprocess_exec", "create_subprocess_shell",
                   "subprocess_exec", "subprocess_shell"}
PROCESS_CALL = re.compile(r"system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|fork(?:pty)?")  # on the os module
DYNAMIC_CODE = {"eval", "exec", "compile", "__import__"}
# Modules that decide. Nobody may rebind a name in them, or in a class they export, from outside.
GATE_MODULES = {"shield", "safety_guard", "upe", "mbc", "eac", "eac_attest", "jurisdiction", "pause_gate",
                "dispatch_guard_hook"}
# Reviewed stdlib HTTP clients. Each has a 15 s timeout, refuses redirects and is reached only through its own wire.
IMPORT_EXCEPTIONS = {
    ("core_os/eac.py", "urllib"),                   # our own EAC worker
    ("core_os/ops_cli/http_wire.py", "urllib"),     # operator CLI -> control plane API
    ("core_os/dr_storage/stdlib_http.py", "urllib"),  # backup offload to object storage / Drive
}


def tracked_files() -> list[Path]:
    try:
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout.split()
        files = [ROOT / f for f in out]
    except (OSError, subprocess.CalledProcessError):
        files = [p for p in ROOT.rglob("*") if p.is_file()]
    return [f for f in files if f.is_file() and not (set(f.relative_to(ROOT).parts) & SKIP_DIRS)]


def check(errors: list[str]) -> None:
    files = tracked_files()
    rel = {f.relative_to(ROOT).as_posix(): f for f in files}

    # R1 / R2
    for name, limit in (("CLAUDE.md", 60), ("STATE.md", 80), ("ARCHITECTURE.md", None), ("CHANGELOG.md", None),
                        (".gitignore", None)):
        path = ROOT / name
        if not path.is_file():
            errors.append(f"R1 missing {name}")
            continue
        if limit is not None and len(path.read_text(encoding="utf-8").splitlines()) >= limit:
            errors.append(f"R1 {name} must be under {limit} lines")
    state = ROOT / "STATE.md"
    if state.is_file() and re.search(r"\b[0-9a-f]{12,40}\b", state.read_text(encoding="utf-8")):
        errors.append("R2 STATE.md contains a commit SHA (circular SHA forbidden)")

    # R3
    for r, f in rel.items():
        name = f.name
        if name == ".env" or (name.startswith(".env.") and name != ".env.example") or name.endswith((".pem", ".key")):
            errors.append(f"R3 secret-like file tracked: {r}")
            continue
        if f.suffix in {".png", ".jpg", ".ico", ".lock"} or f.stat().st_size > 2_000_000:
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if r == "tools/check_pr_rules.py":
            continue
        for pat, label in SECRET_PATTERNS:
            if pat.search(text):
                errors.append(f"R3 {label} in {r}")

    # R4
    migs = sorted(p for r, p in rel.items() if r.startswith("migrations/") and r.endswith(".sql"))
    if not migs:
        errors.append("R4 no migrations found")
    for p in migs:
        sql = re.sub(r"--[^\n]*", "", p.read_text(encoding="utf-8"))
        if re.search(r"CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX|SEQUENCE)\s+(?!IF NOT EXISTS)", sql, re.I):
            errors.append(f"R4 {p.name}: CREATE without IF NOT EXISTS")
        if re.search(r"CREATE\s+(?:FUNCTION|TRIGGER)\b", sql, re.I):
            errors.append(f"R4 {p.name}: use CREATE OR REPLACE for functions/triggers")
        if re.search(r"^\s*(DROP|TRUNCATE|DELETE)\b|ALTER\s+TABLE\s+\w+\s+DROP", sql, re.I | re.M):
            errors.append(f"R4 {p.name}: destructive statement")

    # R5
    for r, f in rel.items():
        if not (r.startswith("tests/") or "/test/" in r) or f.suffix not in {".py", ".ts"}:
            continue
        text = f.read_text(encoding="utf-8")
        for pat in SKIP_TEST_PATTERNS:
            if pat.search(text):
                errors.append(f"R5 skip/xfail/only/todo marker in {r}")

    # R6 / R7
    for r, f in rel.items():
        if not (r.startswith("core_os/") and f.suffix == ".py"):
            continue
        text = f.read_text(encoding="utf-8")
        for m in re.finditer(r"UPDATE\s+mbc_jobs\b", text):
            stmt = text[m.start(): m.start() + 600]
            end = stmt.find('"""') if '"""' in stmt else stmt.find('",')
            stmt = stmt if end < 0 else stmt[:end]
            if "fencing_token" not in stmt:
                line = text[: m.start()].count("\n") + 1
                errors.append(f"R6 unfenced UPDATE mbc_jobs at {r}:{line}")
        if ".send(" in text and r != "core_os/upe.py":
            errors.append(f"R7 outbound .send( outside the UPE chokepoint: {r}")

    # R8
    for need in (".github/workflows/ci.yml", "apps/eac-worker/wrangler.toml", "apps/eac-worker/package-lock.json",
                 "contracts/eac_contract.json", "migrations/001_core_os_schema.sql"):
        if not (ROOT / need).is_file():
            errors.append(f"R8 missing {need}")
    wr = ROOT / "apps/eac-worker/wrangler.toml"
    if wr.is_file():
        cfg = wr.read_text(encoding="utf-8")
        if "new_sqlite_classes" not in cfg:
            errors.append("R8 EAC Durable Object must use SQLite storage (new_sqlite_classes)")
        if re.search(r"^\s*\[\[kv_namespaces\]\]", cfg, re.M):
            errors.append("R8 KV binding present: KV may never hold auth/security authority in PR #1")

    check_safety(errors, rel)


def _pins(errors: list[str]) -> None:
    path = ROOT / "core_os/safety_guard.py"
    spec = importlib.util.spec_from_file_location("_pinned_safety_guard", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
        if dict(mod.CEILINGS) != PINNED_CEILINGS or mod.WARMUP_RAMP != PINNED_RAMP or mod.WAVES != (2, 5, 15, 50):
            errors.append("R10 safety ceilings differ from the pinned values")
        if mod.registry_error() or {k for k, v in mod.LAYERS.items() if v.status == "PROTECTIVE"} != PINNED_PROTECTIVE:
            errors.append("R10 shield registry or the protective / declined split changed")
        if set(mod.LOCKED_FILES) != LOCKED_FILES:
            errors.append("R10 the list of locked files changed")
    except Exception as exc:
        errors.append(f"R10 core_os/safety_guard.py cannot be checked: {type(exc).__name__}")
    finally:
        sys.modules.pop(spec.name, None)


def _calls(fn: ast.AST, owner: str, attr: str) -> list[ast.Call]:
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == attr and isinstance(n.func.value, ast.Name) and n.func.value.id == owner]


def _obeyed(fn: ast.AST, run: ast.Call) -> bool:
    """`x = shield.evaluate(...)` is followed by `if not x.ok:` whose block always leaves the function."""
    for block in (b for n in ast.walk(fn) for b in (getattr(n, "body", None), getattr(n, "orelse", None)) if isinstance(b, list)):
        at = next((i for i, n in enumerate(block) if isinstance(n, ast.Assign) and n.value is run), None)
        if at is None or not isinstance(block[at].targets[0], ast.Name):
            continue
        name = block[at].targets[0].id
        for n in block[at + 1:]:
            if isinstance(n, ast.If) and ast.unparse(n.test) == f"not {name}.ok":
                return isinstance(n.body[-1], (ast.Raise, ast.Return))
            if any(isinstance(x, ast.Name) and x.id == name and isinstance(x.ctx, ast.Store) for x in ast.walk(n)):
                return False
    return False


def _upe_runs_shield(tree: ast.AST) -> bool:
    fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    for name, stage in (("_authorize_tx", "AUTHORIZE"), ("dispatch", "DISPATCH")):
        runs = [c for c in (_calls(fns[name], "shield", "evaluate") if name in fns else [])
                if isinstance(c.args[-1], ast.Attribute) and c.args[-1].attr == stage]
        if len(runs) != 1 or not _obeyed(fns[name], runs[0]):
            return False
        if name == "dispatch":
            sends = _calls(fns[name], "provider", "send")
            if len(sends) != 1 or sends[0].lineno < runs[0].lineno:
                return False
    return True


def _text(node: ast.AST | None) -> str | None:
    """A string literal, also when it is put together with + or an f-string without values."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left), _text(node.right)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        parts = [_text(v) for v in node.values]
        return None if None in parts else "".join(parts)  # type: ignore[arg-type]
    return None


def _bound(tree: ast.AST) -> dict[str, str]:
    """Local name -> what it was imported as: "os", "operator.attrgetter", "gate" (a deciding module or its export)."""
    names: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                gate = a.name.split(".")[-1] in GATE_MODULES and a.asname
                names[a.asname or a.name.split(".")[0]] = "gate" if gate else a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom):
            source = (n.module or "").split(".")[-1]
            for a in n.names:
                gate = source in GATE_MODULES or a.name in GATE_MODULES
                names[a.asname or a.name] = "gate" if gate else f"{n.module}.{a.name}"
    return names


def _bypasses(tree: ast.AST) -> set[str]:
    names = _bound(tree)

    def is_gate(node: ast.AST) -> bool:
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            if isinstance(node, ast.Attribute) and re.fullmatch(r"core_os(?:\.\w+)*\.(\w+)", ast.unparse(node)) \
                    and node.attr in GATE_MODULES:
                return True
            node = node.value
        return isinstance(node, ast.Name) and names.get(node.id) == "gate"

    found = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)) and is_gate(n.value):
            found.add("gate replaced at run time")
        if isinstance(n, ast.Attribute):
            if n.attr == "__dict__" and is_gate(n.value):
                found.add("gate replaced at run time")
            if n.attr in FORBIDDEN_ATTRS or (isinstance(n.value, ast.Name) and names.get(n.value.id) == "os"
                                             and PROCESS_CALL.fullmatch(n.attr)):
                found.add(f"network or process call {n.attr}")
        if isinstance(n, ast.ImportFrom) and not n.level:
            for a in n.names:
                if a.name in FORBIDDEN_ATTRS or (n.module == "os" and PROCESS_CALL.fullmatch(a.name)):
                    found.add(f"network or process call {a.name}")
        if isinstance(n, ast.Call):
            fn = n.func.id if isinstance(n.func, ast.Name) else n.func.attr if isinstance(n.func, ast.Attribute) else ""
            if isinstance(n.func, ast.Name) and fn in DYNAMIC_CODE:
                found.add(f"dynamic code {fn}")
            if fn in ("setattr", "delattr", "vars") and n.args and is_gate(n.args[0]):
                found.add("gate replaced at run time")
            real = names.get(fn, fn).split(".")[-1]
            if real in ("getattr", "attrgetter", "methodcaller") and any(_text(a) == "send" for a in n.args):
                found.add("outbound call outside UPE")
    return found


def check_safety(errors: list[str], rel: dict[str, Path]) -> None:
    # R9
    try:
        want = json.loads((ROOT / "contracts/safety_lock.json").read_text(encoding="utf-8"))["sha256"]
        have = {n: hashlib.sha256((ROOT / n).read_bytes().replace(b"\r\n", b"\n")).hexdigest() for n in LOCKED_FILES}
        if want != have:
            errors.append("R9 safety lock mismatch: review the change, then run tools/safety_lock.py --write")
    except (OSError, ValueError, KeyError, TypeError):
        errors.append("R9 contracts/safety_lock.json or a locked file is missing or unreadable")
    # R10
    _pins(errors)
    # R11 / R12
    for r, f in rel.items():
        if f.suffix != ".py" or r.startswith(("tests/", "tools/")):
            continue
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"))
        except SyntaxError:
            errors.append(f"R12 cannot parse {r}")
            continue
        if r == "core_os/upe.py" and not _upe_runs_shield(tree):
            errors.append("R11 UPE must run the shield in authorize and dispatch, before provider.send")
        errors.extend(f"R12 {what} in {r}" for what in sorted(_bypasses(tree)))
        for n in ast.walk(tree):
            mods = ([a.name for a in n.names] if isinstance(n, ast.Import) else
                    [n.module or ""] if isinstance(n, ast.ImportFrom) else [])
            bad = {m.split(".")[0] for m in mods if not (isinstance(n, ast.ImportFrom) and n.level)} & FORBIDDEN_IMPORTS
            bad = {m for m in bad if (r, m) not in IMPORT_EXCEPTIONS}
            if bad:
                errors.append(f"R12 forbidden import {sorted(bad)[0]} in {r}")
            if r != "core_os/upe.py" and (
                    (isinstance(n, ast.Attribute) and n.attr == "send")
                    or (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("getattr", "__import__")
                        and (n.func.id == "__import__" or any(isinstance(a, ast.Constant) and a.value == "send"
                                                               for a in n.args)))):
                errors.append(f"R12 outbound call outside UPE in {r}")
            if r != "core_os/shield.py" and ((isinstance(n, ast.Attribute) and n.attr == "CHECKS")
                                             or (isinstance(n, ast.alias) and n.name == "CHECKS")):
                errors.append(f"R12 shield check table touched in {r}")


def main() -> int:
    errors: list[str] = []
    check(errors)
    if errors:
        print("check_pr_rules: FAIL")
        for e in errors:
            print(" -", e)
        return 1
    print("check_pr_rules: OK (R1-R12 passed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
