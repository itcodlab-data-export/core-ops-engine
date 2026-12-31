"""The shift plan on small made-up trees. Real-looking addresses are joined at run time."""
from __future__ import annotations

import ast
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

from core_os.shift_manifest import deps_and_guards_plan as plan
from core_os.shift_manifest.fixture_rewrites import flagged, rewrite
from core_os.shift_manifest.plan_model import patch
from core_os.shift_manifest.wire_targets import TARGETS

REPO = Path(__file__).resolve().parent.parent.parent
MAIL = "someone" + "@" + "gmail.com"
RULES = ('FORBIDDEN_IMPORTS = {"urllib", "socket",\n    "requests"}\n'
         'IMPORT_EXCEPTIONS = {("core_os/eac.py", "urllib")}  # old note\n\nX = 1\n')
CLI, STORAGE = TARGETS


def put(root, files):
    for path, text in files.items():
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
    return root


def clients(root, code="import json\nimport urllib.request\n"):
    files = {plan.RULES: RULES}
    for t in TARGETS:
        files[t.source] = code
        for path, edits in t.test_edits:
            text = "".join(old for old, _ in edits)
            files[path] = text + (" http_call\n" if text.endswith("import") else "    pass\n")
    return put(root, files)


def digest(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts}


def apply(root, steps):
    """The patch has to work with plain git, exactly as printed."""
    def git(*args, text=None):
        subprocess.run(["git", *args], cwd=root, input=text, text=True, check=True, capture_output=True)
    git("init", "-q")
    git("add", "-A")
    git("apply", "--index", "-", text=patch(steps))


# ---------------- dependencies ----------------
def test_dependencies_are_added_once_and_in_order(tmp_path):
    put(tmp_path, {"requirements.txt": "psycopg[binary]>=3.2,<4\nhttpx>=0.27,<1\n", "api/requirements.txt": "# api\nfastapi>=0.115,<1\nhttpx >= 0.27, <1\npydantic>=2.7,<3\n"})
    step = plan.dependencies(tmp_path)
    assert step.status == "READY" and step.changes[0].after == "psycopg[binary]>=3.2,<4\nhttpx>=0.27,<1\nfastapi>=0.115,<1\npydantic>=2.7,<3\n"
    apply(tmp_path, [step])
    assert (tmp_path / "requirements.txt").read_text() == step.changes[0].after and plan.dependencies(tmp_path).status == "DONE"


@pytest.mark.parametrize("root,api,status", [
    ("fastapi==1\n", "fastapi>=0.115\n", "BLOCKED"), ("Typing_Extensions>=4\n", "typing-extensions>=4\n", "DONE"),
    ("psycopg>=3\n", "psycopg[binary]>=3\n", "BLOCKED"), ("a>=1\n", "-r other.txt\n", "BLOCKED"), ("a>=1", "b>=1", "READY")])
def test_version_clashes_are_not_guessed_away(tmp_path, root, api, status):
    step = plan.dependencies(put(tmp_path, {"requirements.txt": root, "api/requirements.txt": api}))
    assert step.status == status and (status == "READY") == bool(step.changes)


def test_missing_requirement_files(tmp_path):
    assert plan.dependencies(tmp_path).status == "BLOCKED"
    assert plan.dependencies(put(tmp_path, {"requirements.txt": "a\n"})).status == "NOT_HERE"


# ---------------- network rule ----------------
def test_both_clients_share_one_reviewed_step(tmp_path):
    clients(tmp_path)
    step = plan.network_rule(tmp_path)
    assert step.status == "READY" and step.detail.startswith("REVIEW NEEDED")
    apply(tmp_path, [step])
    scope: dict = {}
    exec((tmp_path / plan.RULES).read_text(), scope)
    assert scope["IMPORT_EXCEPTIONS"] == {("core_os/eac.py", "urllib"), (CLI.dest, "urllib"), (STORAGE.dest, "urllib")} and scope["X"] == 1
    assert "old note" not in (tmp_path / plan.RULES).read_text()
    assert (tmp_path / CLI.dest).is_file() and not (tmp_path / CLI.source).exists()
    assert "monkeypatch" in (tmp_path / CLI.test_edits[0][0]).read_text()
    assert plan.network_rule(tmp_path).status == "DONE"


@pytest.mark.parametrize("code,word", [("import socket\n", "socket"), ("import urllib.request\nfrom requests import get\n", "requests")])
def test_a_client_that_needs_more_than_urllib_is_blocked(tmp_path, code, word):
    step = plan.network_rule(clients(tmp_path, code))
    assert step.status == "BLOCKED" and word in step.problems[0] and not step.changes and patch([step]) == ""


def test_changed_tests_double_files_and_changed_rules_block(tmp_path):
    clients(tmp_path)
    test_file = tmp_path / CLI.test_edits[0][0]
    kept = test_file.read_text()
    test_file.write_text("something else\n")
    assert plan.network_rule(tmp_path).status == "BLOCKED"
    test_file.write_text(kept)
    put(tmp_path, {CLI.dest: "import urllib\n"})
    assert "both places" in plan.network_rule(tmp_path).problems[0]
    put(tmp_path, {plan.RULES: "nothing\n"})
    assert plan.network_rule(tmp_path).status == "BLOCKED"


def test_no_client_no_exception(tmp_path):
    assert plan.network_rule(put(tmp_path, {plan.RULES: RULES})).status == "NOT_HERE"


# ---------------- fixtures ----------------
@pytest.mark.parametrize("template", ['x = "{}"\n', "x = ['a', '{}', 1]\n", 'x = """one {} two\nthree"""\n', 'x = "{0} {0}".upper()\n',
                                      "x = r'{}'\n", "x = b'{}'\n", 'def f():\n    """Doc {}"""\n    return "{}"\n'])
def test_rewrite_keeps_every_value(template):
    source = template.replace("{0}", MAIL).replace("{}", MAIL)
    after, left = rewrite(source)
    assert left == [] and after != source and not flagged(after) and ast.dump(ast.parse(after)) == ast.dump(ast.parse(source))
    assert rewrite(after) == (after, [])


@pytest.mark.parametrize("text", ["user@example.com", "a@b.example.test", "x@y.invalid", "git" + "@github.com", "no address"])
def test_reserved_addresses_stay(text):
    assert rewrite(f'x = "{text}"\n') == (f'x = "{text}"\n', [])


def test_comments_and_f_strings_go_to_a_person(tmp_path):
    source = f'# ask {MAIL}\nx = f"{MAIL} {{1}}"\n'
    assert rewrite(source)[1] == [1, 2]
    put(tmp_path, {"tests/hygiene/scanner.py": "", "tests/a.py": source, "tests/b.py": f'x = "{MAIL}"\n'})
    step = plan.fixtures(tmp_path)
    assert step.status == "BLOCKED" and [p.split(":")[1] for p in step.problems] == ["1", "2"] and MAIL not in str(step.problems)
    assert patch([step]) == ""


def test_fixture_step_states(tmp_path):
    assert plan.fixtures(tmp_path).status == "NOT_HERE"
    put(tmp_path, {"tests/hygiene/scanner.py": "", "tests/a.py": f'x = "{MAIL}"\n', "tests/ok.py": "x = 1\n"})
    step = plan.fixtures(tmp_path)
    assert step.status == "READY" and [c.path for c in step.changes] == ["tests/a.py"]
    apply(tmp_path, [step])
    assert plan.fixtures(tmp_path).status == "DONE"


# ---------------- the whole plan ----------------
def test_plan_is_deterministic_and_writes_nothing(tmp_path):
    clients(tmp_path)
    put(tmp_path, {"requirements.txt": "a>=1\n", "api/requirements.txt": "b>=1\n", "tests/hygiene/scanner.py": "", "tests/a.py": f'x = "{MAIL}"\n'})
    before = digest(tmp_path)
    first, second = ([s.to_dict() for s in plan.build_plan(tmp_path)] for _ in range(2))
    assert first == second and digest(tmp_path) == before and [s["status"] for s in first] == ["READY"] * 3
    change = first[0]["changes"][0]
    assert change["before_sha256"] == before["requirements.txt"] and change["after_sha256"] == hashlib.sha256(b"a>=1\nb>=1\n").hexdigest()


@pytest.mark.parametrize("args,code", [([], 0), (["--patch"], 0)])
def test_command_line(tmp_path, args, code):
    put(tmp_path, {"requirements.txt": "a>=1\n", "api/requirements.txt": "b>=1\n", plan.RULES: RULES})
    run = [sys.executable, "-m", "core_os.shift_manifest", "--root", str(tmp_path), *args]
    done = subprocess.run(run, cwd=REPO, capture_output=True, text=True)
    assert done.returncode == code and ("+b>=1" in done.stdout)
    put(tmp_path, {"api/requirements.txt": "a>=2\n"})
    assert subprocess.run(run, cwd=REPO, capture_output=True).returncode == 1
