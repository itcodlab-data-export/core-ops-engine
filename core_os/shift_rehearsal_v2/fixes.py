"""The Master Shift fixes as pure functions: tree in, changes out. Running one again on its own result gives nothing.

A fix whose files are not merged yet returns no change. A file in an unexpected state raises ShiftError.
"""
from __future__ import annotations

import ast
import re
from typing import Iterable

from .model import Change, ShiftError, Tree
from .samples import SAMPLES

RULES = "tools/check_pr_rules.py"
ROOT_REQ, API_REQ = "requirements.txt", "api/requirements.txt"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_EXCEPTIONS = re.compile(r"^IMPORT_EXCEPTIONS = (\{[^}]*\})", re.M)
_CLI_TEST = "tests/control_bridge/test_ops_cli.py"

# (client waiting in tests, its place in core_os, test edits that the move needs)
CLIENTS = (
    ("tests/dr_heartbeat_devm/stdlib_http.py", "core_os/dr_storage/stdlib_http.py", (
        ("tests/dr_heartbeat_devm/test_r2_transport.py",
         "from .stdlib_http import", "from core_os.dr_storage.stdlib_http import"),)),
    ("tests/control_bridge/http_wire.py", "core_os/ops_cli/http_wire.py", (
        (_CLI_TEST, "from .http_wire import", "from core_os.ops_cli.http_wire import"),
        (_CLI_TEST, "def test_without_an_installed_transport_nothing_is_sent():\n",
         "def test_without_an_installed_transport_nothing_is_sent(monkeypatch):\n"
         "    monkeypatch.setitem(__import__(\"sys\").modules, \"core_os.ops_cli.http_wire\", None)\n"))),
)


def _requirements(text: str) -> dict[str, str]:
    lines = [x.strip() for x in text.splitlines() if x.strip() and not x.strip().startswith("#")]
    out = {}
    for line in lines:
        match = _NAME.match(line)
        if match is None:
            raise ShiftError("a requirements line cannot be read")
        out[re.sub(r"[-_.]+", "-", match[0]).lower()] = line
    return out


def root_requirements(tree: Tree) -> list[Change]:
    """Fix 1: the API's packages in the root file, which is the one CI installs."""
    if API_REQ not in tree:
        return []
    before = tree.get(ROOT_REQ)
    if before is None:
        raise ShiftError(f"{ROOT_REQ} is missing")
    have, need = _requirements(before), _requirements(tree[API_REQ])
    clash = sorted(n for n in need if n in have and have[n].replace(" ", "") != need[n].replace(" ", ""))
    if clash:
        raise ShiftError(f"{clash[0]} has different versions in {ROOT_REQ} and {API_REQ}")
    missing = [need[n] for n in need if n not in have]
    if not missing:
        return []
    gap = "" if before.endswith("\n") or not before else "\n"
    return [Change(ROOT_REQ, before, before + gap + "\n".join(missing) + "\n")]


def anchor_gitignore(tree: Tree) -> list[Change]:
    """Fix 2: `backups/` also hides core_os/backups/ and tests/backups/; `/backups/` does not."""
    before = tree.get(".gitignore")
    if before is None:
        raise ShiftError(".gitignore is missing")
    after = re.sub(r"^([ \t]*)backups/(?=[ \t]*\r?$)", r"\1/backups/", before, flags=re.M)
    return [Change(".gitignore", before, after)] if after != before else []


def network_clients(tree: Tree) -> list[Change]:
    """Fix 3: move each waiting client into core_os with its one-file R12 exception. A person reviews this one."""
    here = [c for c in CLIENTS if c[0] in tree or c[1] in tree]
    if not here:
        return []
    line = _EXCEPTIONS.search(tree.get(RULES, ""))
    if line is None:
        raise ShiftError(f"{RULES} has no IMPORT_EXCEPTIONS line in the expected form")
    changes: list[Change] = []
    edited: dict[str, str] = {}
    for source, dest, edits in here:
        if source not in tree:
            continue
        if dest in tree:
            raise ShiftError(f"{dest} exists in both places")
        changes.append(Change(source, tree[source], tree[source], dest))
        for path, old, new in edits:
            text = edited.get(path, tree.get(path, ""))
            if text.count(old) != 1:
                raise ShiftError(f"{path}: expected text not found exactly once")
            edited[path] = text.replace(old, new)
    changes += [Change(path, tree[path], text) for path, text in sorted(edited.items())]
    allowed = ast.literal_eval(line[1])
    wanted = allowed | {(dest, "urllib") for _, dest, _ in here}
    if wanted != allowed:
        body = "{" + ", ".join(f'("{f}", "{m}")' for f, m in sorted(wanted)) + "}"
        before = tree[RULES]
        changes.append(Change(RULES, before, before[:line.start(1)] + body + before[line.end(1):]))
    return changes


def sample_values(tree: Tree) -> list[Change]:
    """Fix 4: split made-up credentials and addresses. In Python the syntax tree must stay identical."""
    out: dict[str, str] = {}
    for sample in SAMPLES:
        if sample.path not in tree:
            continue
        text = out.get(sample.path, tree[sample.path])
        if sample.old in text:
            if text.count(sample.old) != sample.count:
                raise ShiftError(f"{sample.path}: sample text found an unexpected number of times")
            out[sample.path] = text.replace(sample.old, sample.new)
        elif sample.new not in text:
            raise ShiftError(f"{sample.path}: a listed sample is gone; review the file again")
    for path, after in out.items():
        if path.endswith(".py") and ast.dump(ast.parse(after)) != ast.dump(ast.parse(tree[path])):
            raise ShiftError(f"{path}: the rewrite would change the code")
    return [Change(path, tree[path], after) for path, after in sorted(out.items())]


def combine(tree: Tree, fixes: Iterable) -> list[Change]:
    """Run fixes one after another on the same tree and return one change per file."""
    from .model import apply
    moved: dict[str, str] = {}
    current = dict(tree)
    for fix in fixes:
        changes = fix(current)
        moved.update({c.path: c.new_path for c in changes if c.new_path})
        current = apply(current, changes)
    out = [Change(old, tree[old], tree[old], new) for old, new in sorted(moved.items())]
    if any(current[new] != tree[old] for old, new in moved.items()):
        raise ShiftError("a moved file was also edited")
    return out + [Change(p, tree[p], current[p]) for p in sorted(tree) if p in current and current[p] != tree[p]]
