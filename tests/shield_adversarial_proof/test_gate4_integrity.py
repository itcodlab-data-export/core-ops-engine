"""Gate 4: a changed or missing hash blocks at run time, and CI catches every try to route around the shield."""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from core_os import safety_guard as guard
from core_os import shield

ROOT = Path(__file__).resolve().parents[2]
LOCK = "contracts/safety_lock.json"


@pytest.fixture()
def copy(tmp_path):
    root = tmp_path / "core"
    for name in (*guard.LOCKED_FILES, LOCK):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, root / name)
    assert guard.lock_error(root) is None  # the untouched copy passes
    return root


def flip_one_byte(path: Path, at: int) -> None:
    raw = bytearray(path.read_bytes())
    raw[at] ^= 0x01
    path.write_bytes(bytes(raw))


@pytest.mark.parametrize("name", guard.LOCKED_FILES)
@pytest.mark.parametrize("where", ["first", "middle", "last"])
def test_one_flipped_byte_is_a_mismatch(copy, name, where):
    path = copy / name
    flip_one_byte(path, {"first": 0, "middle": path.stat().st_size // 2, "last": -1}[where])
    assert guard.lock_error(copy) == "SAFETY_LOCK_MISMATCH"


@pytest.mark.parametrize("name", guard.LOCKED_FILES)
def test_one_flipped_byte_blocks_the_real_sender(rig, copy, monkeypatch, name):
    """Same sender, same job: sent with an intact lock, held with one byte changed after the permit."""
    upe, job, real = rig.upe(), rig.job(), guard.lock_error
    monkeypatch.setattr(guard, "lock_error", lambda: real(copy))
    permit = upe.authorize(job).permit
    flip_one_byte(copy / name, 100)
    result = upe.dispatch(job, permit, rig.provider)
    assert (result.status, result.reason) == ("HOLD", "SHIELD:SH-26:SAFETY_LOCK_MISMATCH") and rig.provider.sent == []


def _hashes(**change):
    return json.dumps({"sha256": {**json.loads((ROOT / LOCK).read_text())["sha256"], **change}})


@pytest.mark.parametrize("content,code", [
    (None, "SAFETY_LOCK_UNREADABLE"), ("", "SAFETY_LOCK_UNREADABLE"), ("{}", "SAFETY_LOCK_UNREADABLE"),
    ("[]", "SAFETY_LOCK_UNREADABLE"), ('{"sha256": null}', "SAFETY_LOCK_MISMATCH"), ('{"sha256": {}}', "SAFETY_LOCK_MISMATCH"),
    (_hashes(**{"core_os/upe.py": None}), "SAFETY_LOCK_MISMATCH"), (_hashes(**{"core_os/upe.py": ""}), "SAFETY_LOCK_MISMATCH"),
    (_hashes(**{"core_os/extra.py": "0" * 64}), "SAFETY_LOCK_MISMATCH")])
def test_a_missing_expected_hash_never_opens_the_gate(rig, copy, monkeypatch, content, code):
    path, real = copy / LOCK, guard.lock_error
    path.unlink() if content is None else path.write_text(content)
    assert real(copy) == code
    monkeypatch.setattr(guard, "lock_error", lambda: real(copy))
    decision = rig.upe().authorize(rig.job())
    assert (decision.verdict, decision.rule, decision.permit) == ("HOLD", f"SHIELD:SH-26:{code}", None)


def test_a_missing_locked_file_blocks(copy):
    (copy / "core_os/shield.py").unlink()
    assert guard.lock_error(copy) == "SAFETY_LOCK_UNREADABLE"


@pytest.mark.parametrize("answer", [None, True, 1, "", 0, [], shield._Pass(), RuntimeError("boom")])
def test_a_check_that_does_not_answer_pass_blocks(monkeypatch, answer):
    def check(_ctx):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setitem(shield.CHECKS, "SH-26", check)
    assert shield.run_layer(guard.LAYERS["SH-26"], None) in ("NOT_PASS", "CHECK_ERROR_RuntimeError")


def test_a_removed_check_blocks(monkeypatch):
    monkeypatch.delitem(shield.CHECKS, "SH-50")
    assert shield.run_layer(guard.LAYERS["SH-50"], None) == "NO_CHECK"


# ---------------- CI: tools/check_pr_rules.py ----------------
@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    dst = tmp_path_factory.mktemp("gate") / "repo"
    skip = shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".pytest_cache", "tests", ".next", "docs")
    shutil.copytree(ROOT, dst, ignore=skip)
    return dst


@pytest.fixture()
def gate(repo):
    """errors(path, text): what the PR gate says once one file of a repo copy was added or replaced."""
    spec = importlib.util.spec_from_file_location("p2_rules", ROOT / "tools" / "check_pr_rules.py")
    rules = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rules)
    rules.ROOT = repo
    before: dict[Path, str | None] = {}

    def errors(path: str | None = None, change=None, *, relock: bool = False) -> list[str]:
        for target in (repo / name for name in (path, LOCK) if name):
            before.setdefault(target, target.read_text() if target.exists() else None)
        if path:
            (repo / path).write_text(change((repo / path).read_text()) if callable(change) else change)
        if relock:  # the attacker also refreshes the lock file
            (repo / LOCK).write_text(json.dumps({"sha256": guard.current_hashes(repo)}))
        found: list[str] = []
        rules.check(found)
        return found
    yield errors
    for target, text in before.items():
        target.unlink() if text is None else target.write_text(text)


def test_the_untouched_copy_passes_the_gate(gate):
    assert gate() == []


BYPASSES = {
    "send outside UPE": ("def go(p, j):\n    p.send(j, 'k')\n", "R12"),
    "getattr send": ("def go(p, j):\n    getattr(p, 'send')(j, 'k')\n", "R12"),
    "getattr send, split name": ("def go(p, j):\n    getattr(p, 'se' + 'nd')(j, 'k')\n", "R12"),
    "operator.methodcaller": ("import operator\ngo = operator.methodcaller('send', 1, 'k')\n", "R12"),
    "operator.attrgetter": ("from operator import attrgetter as g\ngo = g('send')\n", "R12"),
    "smtplib": ("import smtplib\n", "R12"), "socket": ("from socket import socket\n", "R12"),
    "dynamic import": ("m = __import__('smt' + 'plib')\n", "R12"),
    "builtins import": ("import builtins\nm = builtins.__import__('x')\n", "R12"),
    "ftplib": ("import ftplib\n", "R12"), "xmlrpc": ("import xmlrpc.client\n", "R12"),
    "websockets": ("import websockets\n", "R12"), "pycurl": ("import pycurl\n", "R12"),
    "asyncio socket": ("import asyncio\nc = asyncio.open_connection('h', 1)\n", "R12"),
    "asyncio subprocess": ("import asyncio\nc = asyncio.create_subprocess_exec('x')\n", "R12"),
    "os.system": ("import os\nos.system('x')\n", "R12"), "os.popen alias": ("from os import popen\n", "R12"),
    "os.execv": ("import os\nos.execv('x', [])\n", "R12"), "ctypes": ("import ctypes\n", "R12"),
    "eval": ("x = eval('1')\n", "R12"), "exec": ("exec('x = 1')\n", "R12"),
    "replace evaluate": ("from core_os import shield\nshield.evaluate = lambda *a: None\n", "R12"),
    "replace evaluate, alias": ("from core_os import shield as s\ns.evaluate = lambda *a: None\n", "R12"),
    "replace lock check": ("from core_os import safety_guard\nsafety_guard.lock_error = lambda: None\n", "R12"),
    "replace lock check, dotted": ("import core_os.safety_guard\ncore_os.safety_guard.lock_error = None\n", "R12"),
    "setattr ceilings": ("from core_os import safety_guard as g\nsetattr(g, 'CEILINGS', {})\n", "R12"),
    "patch UPE class": ("from core_os.upe import UPE\nUPE.dispatch = None\n", "R12"),
    "module dict": ("from core_os import shield\nshield.__dict__['evaluate'] = None\n", "R12"),
    "vars of module": ("from core_os import shield\nvars(shield)['CHECKS'].clear()\n", "R12"),
    "check table": ("from core_os.shield import CHECKS\nCHECKS.clear()\n", "R12"),
    "unfenced update": ('SQL = "UPDATE mbc_jobs SET state = 1"\n', "R6"),
}


@pytest.mark.parametrize("name", BYPASSES)
@pytest.mark.parametrize("folder", ["core_os", "api"])
def test_ci_catches_a_module_that_routes_around_the_shield(gate, name, folder):
    source, rule = BYPASSES[name]
    found = gate(f"{folder}/shadow.py", source)
    if rule == "R6" and folder == "api":  # job writes are only defined in core_os; api has no SQL at all
        return
    assert any(e.startswith(rule) and "shadow.py" in e for e in found), found


TAMPERS = {
    "raise a cap": ("core_os/safety_guard.py", '"mail_daily": 40', '"mail_daily": 400', "R10"),
    "shorten a rest": ("core_os/safety_guard.py", '"strike_1_hours": 72', '"strike_1_hours": 1', "R10"),
    "skip warm-up": ("core_os/safety_guard.py", "WARMUP_RAMP = ((2, 0), (7, 2), (14, 5))", "WARMUP_RAMP = ()", "R10"),
    "decline a protective layer": ("core_os/safety_guard.py", '(50, 1, _P,', '(50, 1, _D,', "R10"),
    "unlock a file": ("core_os/safety_guard.py", '"core_os/shield.py", "core_os/upe.py")', '"core_os/shield.py")', "R10"),
    "drop the dispatch shield": ("core_os/upe.py", "shield.evaluate(conn, job, shield.DISPATCH)", "ALWAYS_OK", "R11"),
    "ignore the dispatch verdict": ("core_os/upe.py", "if not result.ok:\n                    raise _ShieldBlock(v_now, result)",
                                    "if False:\n                    raise _ShieldBlock(v_now, result)", "R11"),
    "ignore the authorize verdict": ("core_os/upe.py", "if not result.ok:\n                conn.execute(", "if False:\n                conn.execute(", "R11"),
}


@pytest.mark.parametrize("name", TAMPERS)
def test_ci_catches_an_edit_of_a_locked_file_even_with_a_refreshed_lock(gate, name):
    path, old, new, rule = TAMPERS[name]

    def edit(text: str) -> str:
        assert text.count(old) == 1, name
        return text.replace(old, new)
    assert any(e.startswith("R9") for e in gate(path, edit))                 # lock not refreshed
    assert any(e.startswith(rule) for e in gate(relock=True)), name          # lock refreshed: still caught
