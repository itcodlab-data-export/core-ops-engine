"""Static review of the two parked network clients before gate R12 lets them into core_os.

Each check looks for one property in the syntax tree. Passing all of them is not an approval: a person reads the
file and records its SHA-256, and any later change of the file makes that approval void.
"""
from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Mapping

ALLOWED_IMPORTS = {"__future__", "json", "typing", "urllib.error", "urllib.request", "core_os.dr_storage.wire"}
SAFE_PREFIXES = ("https://", "http://127.0.0.1:")


@dataclass(frozen=True)
class Client:
    name: str
    pr: int
    parked: str
    active: str
    read_at: str            # SHA-256 of the file as it was reviewed for this audit
    checks: tuple[str, ...]


def _calls(tree: ast.AST) -> Iterator[tuple[str, ast.Call]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield (node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")), node


def _imports_only_known(tree: ast.AST) -> bool:
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and not n.level}
    dynamic = any(name in ("__import__", "import_module", "eval", "exec") for name, _ in _calls(tree))
    return names <= ALLOWED_IMPORTS and not dynamic


def _own_opener_only(tree: ast.AST) -> bool:
    words = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} | {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    return "build_opener" in words and not words & {"urlopen", "urlretrieve", "install_opener", "URLopener", "FancyURLopener"}


def _opener_args(tree: ast.AST) -> list[ast.expr]:
    openers = [call for name, call in _calls(tree) if name == "build_opener"]
    return openers[0].args if len(openers) == 1 else []


def _refuses_redirects(tree: ast.AST) -> bool:
    """A handler whose redirect_request can only return None, and that the opener really uses."""
    safe = set()
    for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
        if any(ast.unparse(b).endswith("HTTPRedirectHandler") for b in cls.bases) and [
                getattr(m, "name", "") for m in cls.body if isinstance(m, ast.FunctionDef)] == ["redirect_request"]:
            returns = [r for r in ast.walk(cls) if isinstance(r, ast.Return)]
            if all(r.value is None or (isinstance(r.value, ast.Constant) and r.value.value is None) for r in returns):
                safe.add(cls.name)
    return any((a.func if isinstance(a, ast.Call) else a).id in safe for a in _opener_args(tree)
               if isinstance(a.func if isinstance(a, ast.Call) else a, ast.Name))


def _ignores_proxy_env(tree: ast.AST) -> bool:
    return any(ast.unparse(a).endswith("ProxyHandler({})") for a in _opener_args(tree))


def _caps_answers(tree: ast.AST) -> bool:
    reads = [call for name, call in _calls(tree) if name == "read"]
    return bool(reads) and all(len(c.args) == 1 for c in reads)


def _has_timeout(tree: ast.AST) -> bool:
    opens = [c for name, c in _calls(tree) if name in ("open", "_open")]
    return bool(opens) and all(any(k.arg == "timeout" for k in c.keywords) for c in opens)


def _checks_scheme(tree: ast.AST) -> bool:
    """`if not <url>.startswith(<safe prefixes>): raise ...` somewhere in the client."""
    for node in (n for n in ast.walk(tree) if isinstance(n, ast.If)):
        test = node.test
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Call) \
                and getattr(test.operand.func, "attr", "") == "startswith" and isinstance(node.body[0], ast.Raise):
            try:
                given = ast.literal_eval(test.operand.args[0])
            except (ValueError, IndexError):
                continue
            prefixes = given if isinstance(given, tuple) else (given,)
            if prefixes and set(prefixes) <= set(SAFE_PREFIXES):
                return True
    return False


CHECKS: dict[str, Callable[[ast.AST], bool]] = {
    "KNOWN_IMPORTS_ONLY": _imports_only_known, "OWN_OPENER_ONLY": _own_opener_only, "REDIRECTS_REFUSED": _refuses_redirects,
    "PROXY_ENV_IGNORED": _ignores_proxy_env, "ANSWER_SIZE_CAPPED": _caps_answers, "TIMEOUT_SET": _has_timeout,
    "SCHEME_CHECKED": _checks_scheme}
_COMMON = tuple(c for c in CHECKS if c != "SCHEME_CHECKED")
CLIENTS = (
    Client("operator CLI", 17, "tests/control_bridge/http_wire.py", "core_os/ops_cli/http_wire.py",
           "3d92fcc58d8b040c2b33ac3522e00f6bbb3db4c79f73e0d2853a663211706eff", _COMMON),  # wire.py checks its address
    Client("backup storage", 16, "tests/dr_heartbeat_devm/stdlib_http.py", "core_os/dr_storage/stdlib_http.py",
           "df886fdadee8cd901f9585189b36bdd4eda0c081fcd9492916ee88b55d488e7c", tuple(CHECKS)))


def failed(source: str, checks: tuple[str, ...] = tuple(CHECKS)) -> list[str]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return ["UNREADABLE"]
    return [name for name in checks if not CHECKS[name](tree)]


def review(root: Path, approved: Mapping[str, str] | None = None) -> dict[str, dict]:
    """`approved` maps a client name to the SHA-256 a person signed off. Without it nothing gets past NEEDS_APPROVAL."""
    report = {}
    for client in CLIENTS:
        files = [p for p in (client.parked, client.active) if (root / p).is_file()]
        if len(files) != 1:
            report[client.name] = {"status": "IN_BOTH_PLACES" if files else "NOT_HERE", "file": None, "failed": []}
            continue
        raw = (root / files[0]).read_bytes()
        digest, problems = hashlib.sha256(raw).hexdigest(), failed(raw.decode("utf-8", "replace"), client.checks)
        state = "CHANGES_NEEDED" if problems else "APPROVED" if (approved or {}).get(client.name) == digest else "NEEDS_APPROVAL"
        report[client.name] = {"status": state, "file": files[0], "failed": problems, "sha256": digest,
                               "same_as_audited": digest == client.read_at}
    return report
