from __future__ import annotations

import ast
import subprocess

import pytest

from core_os.shift_rehearsal_v2 import fixes, guard_pins, inventory, planner, rehearse
from core_os.shift_rehearsal_v2.model import Change, ShiftError, apply
from core_os.shift_rehearsal_v2.samples import SAMPLES

from .support import BASE, PR_FILES, RULES, records


def merged(without=()):
    tree = dict(BASE)
    for n, files in PR_FILES.items():
        if n not in without:
            tree.update(files)
    return tree


def fixed(tree, fix):
    return apply(tree, fix(tree))


@pytest.fixture(scope="module")
def shifted():
    steps = planner.plan(inventory.load(records()))
    return rehearse.rehearse(BASE, steps, PR_FILES)


@pytest.mark.parametrize("name", list(planner.FIXES))
def test_every_fix_changes_something_once_then_nothing(name):
    fix = planner.FIXES[name]
    tree = merged()
    once = fixed(tree, fix)
    assert once != tree and fix(once) == []


def test_whole_rehearsal_leaves_nothing_to_fix(shifted):
    assert rehearse.remaining(shifted) == []


def test_fixing_step_by_step_equals_fixing_at_the_end(shifted):
    tree = merged()
    assert apply(tree, rehearse.remaining(tree)) == shifted


def test_rehearsal_refuses_a_pr_that_replaces_a_file():
    steps = planner.plan(inventory.load(records()))
    files = {**PR_FILES, 20: {"core_os/db.py": "x = 1\n"}}
    with pytest.raises(ShiftError, match="#20 would replace core_os/db.py"):
        rehearse.rehearse(BASE, steps, files)


# --- requirements

def test_api_packages_reach_the_root_file(shifted):
    assert shifted["requirements.txt"] == BASE["requirements.txt"] + (
        "fastapi>=0.115,<1\npydantic>=2.7,<3\nuvicorn>=0.30,<1\nhttpx>=0.27,<1\n")


@pytest.mark.parametrize("root,expected", [
    ("fastapi>=1", ["fastapi>=1", "Uvicorn"]), ("FastAPI>=1\n", ["FastAPI>=1", "Uvicorn"]), ("", ["fastapi>=1", "Uvicorn"])])
def test_requirements_merge(root, expected):
    tree = {"requirements.txt": root, "api/requirements.txt": "fastapi>=1\n# note\nUvicorn\n"}
    if "FastAPI" in root:  # same package, another spelling: a person decides
        with pytest.raises(ShiftError, match="different versions"):
            fixes.root_requirements(tree)
    else:
        assert fixed(tree, fixes.root_requirements)["requirements.txt"].splitlines() == expected


def test_requirements_problems():
    with pytest.raises(ShiftError, match="different versions"):
        fixes.root_requirements({"requirements.txt": "httpx<1\n", "api/requirements.txt": "httpx<2\n"})
    with pytest.raises(ShiftError, match="cannot be read"):
        fixes.root_requirements({"requirements.txt": "-r other\n", "api/requirements.txt": "a\n"})
    with pytest.raises(ShiftError, match="missing"):
        fixes.root_requirements({"api/requirements.txt": "a\n"})
    assert fixes.root_requirements({"requirements.txt": "a\n"}) == []


# --- .gitignore

@pytest.mark.parametrize("before,after", [
    ("backups/\n", "/backups/\n"), ("a\nbackups/", "a\n/backups/"), ("backups/ \n", "/backups/ \n"),
    ("backups/\r\n", "/backups/\r\n"), ("  backups/\n", "  /backups/\n"), ("backups/\nbackups/\n", "/backups/\n/backups/\n")])
def test_trap_is_anchored(before, after):
    assert fixed({".gitignore": before}, fixes.anchor_gitignore)[".gitignore"] == after


@pytest.mark.parametrize("text", ["/backups/\n", "core_os/backups/\n", "# backups/\n", "!backups/\n", "backups/x\n",
                                  "my-backups/\n", "backups/**\n", ""])
def test_other_lines_stay(text):
    assert fixes.anchor_gitignore({".gitignore": text}) == []


@pytest.mark.parametrize("patched", [False, True])
def test_git_itself_agrees_about_the_trap(tmp_path, patched):
    text = BASE[".gitignore"]
    if patched:
        text = fixed({".gitignore": text}, fixes.anchor_gitignore)[".gitignore"]
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text(text)

    def ignored(path):
        return subprocess.run(["git", "-C", str(tmp_path), "check-ignore", "-q", path]).returncode == 0
    assert ignored("core_os/backups/new.py") is not patched and ignored("tests/backups/new.py") is not patched
    assert ignored("backups/dump.bin")


def test_missing_gitignore_is_an_error():
    with pytest.raises(ShiftError):
        fixes.anchor_gitignore({})


# --- network clients

def test_clients_move_with_one_exception_each(shifted):
    for source, dest, _ in fixes.CLIENTS:
        assert source not in shifted and dest in shifted
    line = next(x for x in shifted[RULES].splitlines() if x.startswith("IMPORT_EXCEPTIONS"))
    assert ast.literal_eval(line.split(" = ")[1].split("  #")[0]) == {
        ("core_os/eac.py", "urllib"), ("core_os/dr_storage/stdlib_http.py", "urllib"),
        ("core_os/ops_cli/http_wire.py", "urllib")}
    assert "A = 1\n" in shifted[RULES] and shifted[RULES].endswith("B = 2\n")


def test_no_client_means_no_exception():
    assert fixes.network_clients(merged(without=(16, 17))) == []
    only_16 = fixed(merged(without=(17,)), fixes.network_clients)
    assert "dr_storage/stdlib_http.py" in only_16[RULES] and "ops_cli" not in only_16[RULES]


def test_client_problems_are_refused():
    source, dest, edits = fixes.CLIENTS[0]
    with pytest.raises(ShiftError, match="both places"):
        fixes.network_clients({**merged(), dest: "x"})
    with pytest.raises(ShiftError, match="exactly once"):
        fixes.network_clients({**merged(), edits[0][0]: "changed\n"})
    with pytest.raises(ShiftError, match="IMPORT_EXCEPTIONS"):
        fixes.network_clients({**merged(), RULES: "nothing\n"})


# --- made-up values

@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: f"{s.pr}-{s.path.rsplit('/', 1)[-1]}-{s.line}-{SAMPLES.index(s)}")
def test_each_sample_is_rewritten_without_changing_its_value(shifted, sample):
    before, after = PR_FILES[sample.pr][sample.path], shifted[sample.path]
    assert sample.old in before and sample.old not in after and sample.new in after
    if sample.path.endswith(".py"):
        assert ast.dump(ast.parse(before)) == ast.dump(ast.parse(after))


def test_changed_sample_files_need_a_new_review():
    path = SAMPLES[0].path
    with pytest.raises(ShiftError, match="review the file again"):
        fixes.sample_values({path: "x = 1\n"})
    with pytest.raises(ShiftError, match="unexpected number"):
        fixes.sample_values({path: f'a = "{SAMPLES[0].old}"\nb = "{SAMPLES[0].old}"\n'})


# --- guard pins

def test_pins_match_the_reviewed_modules(shifted):
    network = shifted[guard_pins.NETWORK_TEST]
    assert 'users == {"asgi_probe.py", "eac.py", "http_wire.py", "stdlib_http.py"} and opens == {("eac.py", "Request")' in network
    text = shifted[guard_pins.SQL_TEST]
    assert ('dynamic == ["migration_guard.py", "migration_guard.py", "dev_memory.py", "db.py", "connection_pool.py", "mbc.py"]'
            ) in text and "and n.args:" in text


@pytest.mark.parametrize("path,source,", [
    ("core_os/new/fetch.py", "import requests\n"), ("core_os/new/fetch.py", "from http import client\n"),
    ("core_os/new/fetch.py", "import subprocess\n"), ("core_os/new/q.py", "def f(c, x):\n    c.execute(f'DROP {x}')\n"),
    ("core_os/new/q.py", "def f(c, x):\n    c.execute('A %s' % x)\n"), ("core_os/new/eac.py", "import socket\n"),
    ("core_os/new/o.py", "def f(m, u):\n    m.urlopen(u)\n")])
def test_unreviewed_code_blocks_the_pin(path, source):
    with pytest.raises(ShiftError, match="read it before the pin changes"):
        guard_pins.guard_pins({**merged(), path: source})


def test_the_older_form_of_the_network_pin():
    older = fixed(merged(without=(31,)), fixes.network_clients)
    text = fixed(older, guard_pins.guard_pins)[guard_pins.NETWORK_TEST]
    assert 'sorted(opens) == [("eac.py", "Request"), ("eac.py", "urlopen"), ("http_wire.py", "Request")' in text


def test_newer_copies_win_and_nothing_else_may_replace_a_file(shifted):
    assert shifted["apps/dashboard/proxy.txt"] == "v2\n"
    recs = records(n31={"updates": [11, 13, 23], "paths": ["docs/x.md"]})
    with pytest.raises(ShiftError, match="#31 would replace"):
        steps = [planner.Step(s.pr, s.branch, s.head_sha, s.fixes, ()) for s in planner.plan(inventory.load(recs))]
        rehearse.rehearse(BASE, steps, PR_FILES)


def test_pin_in_an_unknown_form_is_refused():
    tree = {**merged(), guard_pins.NETWORK_TEST: "def t(users):\n    assert users == {'x'}\n"}
    with pytest.raises(ShiftError, match="expected form"):
        guard_pins.guard_pins(tree)
    assert guard_pins.guard_pins(merged(without=(23, 31))) == []


# --- patches

def test_patch_applies_with_git_and_the_command_line_agrees(tmp_path, capsys, shifted):
    tree = merged()
    for path, text in tree.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text, encoding="utf-8")
    assert rehearse.main([str(tmp_path)]) == 0
    patch = capsys.readouterr().out
    assert rehearse.read_tree(tmp_path) == tree  # printing changed nothing
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "apply", "-"], input=patch, text=True, check=True)
    assert rehearse.read_tree(tmp_path) == shifted
    assert rehearse.main([str(tmp_path)]) == 0 and capsys.readouterr().out == ""
    (tmp_path / RULES).write_text("nothing\n")
    (tmp_path / "tests/dr_heartbeat_devm").mkdir(exist_ok=True)
    (tmp_path / fixes.CLIENTS[0][0]).write_text("x = 1\n")
    assert rehearse.main([str(tmp_path)]) == 1


def test_apply_refuses_an_unexpected_state():
    with pytest.raises(ShiftError):
        apply({"a": "2"}, [Change("a", "1", "3")])
    with pytest.raises(ShiftError):
        apply({"a": "1", "b": ""}, [Change("a", "1", "1", "b")])
