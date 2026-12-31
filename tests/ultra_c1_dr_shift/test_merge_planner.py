from __future__ import annotations

import json
import random

import pytest

from core_os.shift_orchestrator import merge_planner as mp
from core_os.shift_orchestrator.dependency_scan import infer_dependencies, shadowed_modules, undeclared_packages
from core_os.shift_orchestrator.merge_planner import Branch, PlanError, plan


def branch(pr, *paths, needs=()):
    return Branch(pr, f"feat/{pr}", paths or (f"pkg{pr}/a.py",), tuple(needs))


def test_disjoint_branches_merge_by_number():
    result = plan([branch(n) for n in (19, 4, 8, 16, 7)])
    assert result.order == (4, 7, 8, 16, 19) and result.overlaps == () and result.needs_refresh == ()


def test_input_order_never_changes_the_plan():
    items = [branch(n, "shared.py", f"p{n}/x.py", needs=[4] if n == 5 else []) for n in (4, 5, 6, 8, 16)]
    expected = plan(items)
    for seed in range(50):
        random.Random(seed).shuffle(items)
        assert plan(items) == expected


def test_dependencies_beat_numbers():
    assert plan([branch(4, needs=[9]), branch(5), branch(9)]).order == (5, 9, 4)
    assert plan([branch(1, needs=[2]), branch(2, needs=[3]), branch(3)]).order == (3, 2, 1)


def test_pr_8_always_goes_before_16():
    result = plan([branch(16), branch(8, needs=[20]), branch(20)])
    assert result.order == (20, 8, 16)
    with pytest.raises(PlanError, match="#16 needs PR #8"):
        plan([branch(16)])
    assert plan([branch(16)], merged=[8]).order == (16,)
    with pytest.raises(PlanError, match="circular"):
        plan([branch(8, needs=[16]), branch(16)])


@pytest.mark.parametrize("items,merged,message", [
    ([branch(1, needs=[2]), branch(2, needs=[1])], (), "circular"),
    ([branch(1, needs=[1])], (), "circular"),
    ([branch(1, needs=[99])], (), "neither open nor merged"),
    ([branch(1), branch(1)], (), "twice"),
    ([branch(1), Branch(2, "feat/1", ("b",))], (), "twice"),
    ([branch(1)], (1,), "both open and merged"),
    ([Branch(1, "a", ())], (), "no file list"),
])
def test_unsafe_input_is_refused(items, merged, message):
    with pytest.raises(PlanError, match=message):
        plan(items, merged)


def test_overlap_names_both_sides_and_the_files():
    result = plan([branch(5, "a.py", "b.py"), branch(6, "b.py", "c.py"), branch(7, "d.py")])
    overlap, = result.overlaps
    assert (overlap.first, overlap.second, overlap.paths) == (5, 6, ("b.py",)) and result.needs_refresh == (6,)


@pytest.mark.parametrize("a,b,expected", [
    (["x/a.py"], ["x/b.py"], ()), (["X/a.py"], ["x/a.py"], ("X/a.py",)), (["x"], ["x/a.py"], ("x",)),
    (["x/y/a"], ["x/y"], ("x/y",)), (["xy/a"], ["x"], ()),
])
def test_shared_paths(a, b, expected):
    assert mp.shared_paths(a, b) == expected


def test_gitignore_patch_is_exact_and_repeatable():
    text = "*.csv\nbackups/\n/backups/x\nmy-backups/\n# backups/\n"
    fixed, diff = mp.patch_gitignore(text)
    assert fixed == "*.csv\n/backups/\n/backups/x\nmy-backups/\n# backups/\n"
    assert "-backups/\n+/backups/\n" in diff and diff.count("\n+") == 2  # header and one line
    assert mp.patch_gitignore(fixed) == (fixed, "")


def test_render_puts_the_patch_straight_after_pr_8():
    items = [branch(4), branch(8), branch(16, "pkg4/a.py")]
    lines = mp.render(plan(items), items, "diff").splitlines()
    assert lines == ["1. merge #4 feat/4", "2. merge #8 feat/8", "3. patch .gitignore: backups/ -> /backups/",
                     "4. merge #16 feat/16 (refresh from main first: shares files with #4)"]
    done = [branch(16)]
    assert mp.render(plan(done, [8]), done, "diff").startswith("1. patch .gitignore")


def test_command_line(tmp_path, capsys):
    source, ignore = tmp_path / "plan.json", tmp_path / "ignore"
    source.write_text(json.dumps({"branches": [{"pr": 16, "name": "b", "paths": ["b"]}, {"pr": 8, "name": "a", "paths": ["a"]}]}))
    ignore.write_text("backups/\n")
    assert mp.main([str(source), str(ignore)]) == 0
    assert capsys.readouterr().out == "1. merge #8 a\n2. patch .gitignore: backups/ -> /backups/\n3. merge #16 b\n"
    assert ignore.read_text() == "backups/\n"  # it plans; it does not edit
    for bad in ("{}", "nope", '{"branches": [{"pr": 16, "name": "b", "paths": ["b"]}]}'):
        source.write_text(bad)
        assert mp.main([str(source)]) == 1
    assert mp.main([]) == 1


def test_dependencies_are_found_in_imports():
    sources = {
        8: {"core_os/backups/__init__.py": "", "core_os/backups/sources.py": ""},
        16: {"core_os/dr/job.py": "def f():\n    try:\n        from .. import backups\n    except ImportError: pass\n"},
        20: {"core_os/x.py": "from core_os.backups.sources import a"},
        21: {"core_os/y.py": "import core_os.x\nimport json, core_os.errors"},
        22: {"core_os/z/__init__.py": "from . import own", "core_os/z/own.py": "from ..x import q", "notes.md": "import core_os.x"},
    }
    assert infer_dependencies(sources) == {8: set(), 16: {8}, 20: {8}, 21: {20}, 22: {20}}


def test_unparsable_source_is_an_error_not_no_dependencies():
    with pytest.raises(SyntaxError):
        infer_dependencies({1: {"a.py": "def ("}})


def test_a_module_already_on_main_is_not_a_dependency():
    sources = {15: {"core_os/inbound/__init__.py": ""}, 9: {"core_os/a.py": "from core_os.inbound import receive"}}
    assert infer_dependencies(sources)[9] == {15}
    assert infer_dependencies(sources, {"core_os/inbound.py"})[9] == set()


def test_package_that_hides_a_module_is_reported():
    base = {"core_os/inbound.py", "core_os/db.py"}
    assert shadowed_modules(["core_os/inbound/__init__.py", "core_os/new/__init__.py"], base) == ["core_os/inbound.py"]
    assert shadowed_modules(["core_os/inbound/x.py"], base) == []


def test_undeclared_packages():
    files = {"api/a.py": "import json, fastapi.testclient\nimport yaml\nfrom . import b\nfrom core_os import db",
             "api/b.py": "from psycopg import sql", "x.md": "import nothing"}
    needs = "psycopg[binary]>=3.2,<4\n# comment\nPyYAML==6\n"
    assert undeclared_packages(files, needs, {"api", "core_os"}) == ["fastapi"]
