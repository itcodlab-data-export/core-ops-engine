"""Fix 5: PR #23 pins which modules may reach the network or build SQL. Those pins describe `main` before the shift.

New entries come only from the reviewed lists below. A module that is not listed blocks the fix, so the guard keeps
its purpose: someone has to read new code before it is allowed.
"""
from __future__ import annotations

import ast

from .model import Change, ShiftError, Tree

NETWORK_TEST = "tests/security_chaos/test_ssrf_and_network_isolation.py"
SQL_TEST = "tests/security_chaos/test_auth_and_injection_guards.py"
NETWORK = {"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp", "smtplib", "imaplib", "ftplib",
           "telnetlib", "websockets", "asyncio", "subprocess", "ctypes"}  # same set as the guard

REVIEWED_NETWORK = {
    "core_os/eac.py": "client of our own EAC worker",
    "core_os/dr_storage/stdlib_http.py": "storage client; refuses redirects, 15 s limit",
    "core_os/ops_cli/http_wire.py": "operator CLI client; refuses redirects, 15 s limit",
    "core_os/ops_cli/asgi_probe.py": "asyncio only, runs the app in memory, opens no connection",
}
REVIEWED_SQL = {
    "core_os/db.py": "runs migration files from the repo",
    "core_os/mbc.py": "one of two constant lease clauses",
    "core_os/chaos_drills/migration_guard.py": "runs migration files from the repo",
    "core_os/cluster/dev_memory.py": "one of two constant WHERE clauses; values are bound",
    "core_os/db_repositories/connection_pool.py": "runs migration files from the repo",
}
_OLD_NETWORK = 'assert users == {"eac.py"} and sorted(opens) == [("eac.py", "Request"), ("eac.py", "urlopen")]'
_NEW_NETWORK = 'assert users == {"eac.py"} and opens == {("eac.py", "Request"), ("eac.py", "build_opener")}'  # PR #31
_OLD_SQL = 'assert dynamic == ["db.py", "mbc.py"]'


def _modules(tree: Tree) -> list[tuple[str, ast.AST]]:
    paths = sorted((p for p in tree if p.startswith("core_os/") and p.endswith(".py")), key=lambda p: p.split("/"))
    return [(p, ast.parse(tree[p])) for p in paths]


def network_use(tree: Tree, openers: tuple[str, ...] = ("urlopen", "Request")) -> tuple[set[str], list[tuple[str, str]]]:
    """(modules with a network import, opener attributes), seen the way the guard sees them."""
    users, opens = set(), []
    for path, module in _modules(tree):
        for node in ast.walk(module):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import) else
                     [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            users |= {path for name in names if name.split(".")[0] in NETWORK}
            if isinstance(node, ast.Attribute) and node.attr in openers:
                opens.append((path, node.attr))
    return users, opens


def dynamic_sql(tree: Tree) -> list[str]:
    """One entry per execute() whose statement is built at run time, in the guard's order."""
    found = []
    for path, module in _modules(tree):
        for node in ast.walk(module):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("execute", "executemany") and node.args
                    and any(isinstance(x, (ast.JoinedStr, ast.Call, ast.Mod)) for x in ast.walk(node.args[0]))):
                found.append(path)
    return found


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _pin(tree: Tree, path: str, starts: str, first: str, wanted: str) -> list[Change]:
    before = tree[path]
    lines = [x for x in before.splitlines() if x.strip().startswith(starts)]
    if len(lines) != 1 or (first not in lines[0] and not lines[0].strip().endswith("# reviewed list")):
        raise ShiftError(f"{path}: the pinned line is not in the expected form")
    new = lines[0][:len(lines[0]) - len(lines[0].lstrip())] + wanted + "  # reviewed list"
    return [] if lines[0] == new or lines[0].strip() == wanted else [Change(path, before, before.replace(lines[0], new))]


# execute() with no positional argument (a Drive request, for example) makes the SQL guard crash on args[0].
_ARGS_OLD = 'n.func.attr in ("execute", "executemany"):'
_ARGS_NEW = 'n.func.attr in ("execute", "executemany") and n.args:'


def guard_pins(tree: Tree) -> list[Change]:
    if NETWORK_TEST not in tree and SQL_TEST not in tree:
        return []
    newer = '"build_opener"' in tree.get(NETWORK_TEST, "")  # the version from PR #31 collects a set
    users, opens = network_use(tree, ("urlopen", "Request") + (("build_opener",) if newer else ()))
    sql = dynamic_sql(tree)
    unknown = sorted((users | {p for p, _ in opens}) - set(REVIEWED_NETWORK)) + sorted(set(sql) - set(REVIEWED_SQL))
    if unknown:
        raise ShiftError(f"{unknown[0]} is not on a reviewed list; read it before the pin changes")
    changes = []
    if NETWORK_TEST in tree:
        names = "{" + ", ".join(f'"{n}"' for n in sorted(map(_name, users))) + "}"
        found = sorted((_name(p), a) for p, a in opens)
        pairs = ", ".join(f'("{n}", "{a}")' for n, a in (sorted(set(found)) if newer else found))
        changes += _pin(tree, NETWORK_TEST, "assert users == ", _NEW_NETWORK if newer else _OLD_NETWORK,
                        f"assert users == {names} and " + (f"opens == {{{pairs}}}" if newer else f"sorted(opens) == [{pairs}]"))
    if SQL_TEST in tree:
        text = tree[SQL_TEST]
        fixed = text if _ARGS_NEW in text else text.replace(_ARGS_OLD, _ARGS_NEW)
        listed = "[" + ", ".join(f'"{_name(p)}"' for p in sql) + "]"
        pinned = _pin({SQL_TEST: fixed}, SQL_TEST, "assert dynamic == ", _OLD_SQL, f"assert dynamic == {listed}")
        after = pinned[0].after if pinned else fixed
        if after != text:
            changes.append(Change(SQL_TEST, text, after))
    return changes
