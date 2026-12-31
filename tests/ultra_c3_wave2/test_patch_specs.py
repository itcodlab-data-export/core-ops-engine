from __future__ import annotations

import copy

import pytest

from core_os.public_export_verifier import patch_spec_validator as v
from core_os.public_export_verifier.fix_manifest import load, resolved

from .samples import HOST, LEAKS, MAIL

FIXES = {e["id"]: e for e in load()}
DIFF = ["--- a/core_os/x.py", "+++ b/core_os/x.py", "@@ -1,3 +1,3 @@", " a = 1", "-b = 2", "+b = 3", " c = 4"]


def entry(**changes):
    return {**copy.deepcopy(FIXES["FIX-4"]), "paths": ["core_os/x.py"], "diff": list(DIFF), **changes}


def before_and_after(fix):
    """The smallest files the diff fits, before and after."""
    old, new = {}, {}
    for patch in v.parse_diff(fix["diff"]):
        lines: list[str] = []
        for start, body in patch.hunks:
            lines += [""] * (start - 1 - len(lines)) + [x[1:] for x in body if x[0] in " -"]
        old[patch.path] = "\n".join(lines) + "\n"
        new[patch.path] = v.apply_to_text(patch, old[patch.path])
    return old, new


def test_the_four_failures_are_covered():
    assert [(e["id"], e["owner_pr"]) for e in load()] == [("FIX-1", 15), ("FIX-2", 23), ("FIX-3", 23), ("FIX-4", 6)]


@pytest.mark.parametrize("fix", FIXES)
def test_fix_spec_is_valid_and_resolves_its_failure(fix):
    spec = FIXES[fix]
    assert v.validate_entry(spec) == []
    old, new = before_and_after(spec)
    assert not resolved(spec, old)
    assert resolved(spec, new)
    assert not resolved(spec, {}), "a missing file is not a fix"


def test_activating_both_network_clients_also_resolves_fix_1():
    both = {"core_os/dr_storage/stdlib_http.py": "", "core_os/ops_cli/http_wire.py": ""}
    assert resolved(FIXES["FIX-1"], both)
    assert not resolved(FIXES["FIX-1"], {"core_os/dr_storage/stdlib_http.py": ""})


def test_the_race_line_must_really_be_gone():
    path = "core_os/runtime/reaper/process.py"
    line = "        return pid == self.pid"
    assert not resolved(FIXES["FIX-4"], {path: line + " or not self.alive()\n"})
    assert resolved(FIXES["FIX-4"], {path: line + "\n"})


def test_plain_entry_is_valid():
    assert v.validate_entry(entry()) == []


@pytest.mark.parametrize("path", [
    "../x.py", "/etc/passwd", "a/../b.py", "a//b.py", "a\\b.py", ".git/config", "a/.git/hooks/x", "", None, "a b.py", "./x.py",
])
def test_unsafe_path(path):
    assert not v.safe_path(path)
    assert any(x.startswith("PATH_UNSAFE") for x in v.validate_entry(entry(paths=[path])))


@pytest.mark.parametrize("path", sorted(v.LOCKED) + [".github/workflows/ci.yml"])
def test_locked_file(path):
    diff = [x.replace("core_os/x.py", path) for x in DIFF]
    assert v.validate_entry(entry(paths=[path], diff=diff)) == [f"PATH_LOCKED:{path}"]


@pytest.mark.parametrize("paths", [["core_os/y.py"], ["core_os/x.py", "core_os/y.py"]])
def test_declared_and_touched_files_must_match(paths):
    assert "PATHS_DIFFER" in v.validate_entry(entry(paths=paths))


def test_undeclared_second_file_is_caught():
    more = [x.replace("x.py", "y.py") for x in DIFF]
    assert v.validate_entry(entry(diff=DIFF + more)) == ["PATHS_DIFFER"]
    assert v.validate_entry(entry(diff=DIFF + DIFF)) == ["PATHS_DIFFER"]


@pytest.mark.parametrize("diff", [
    ["x"], DIFF[:2], DIFF[:-1], DIFF[2:], [*DIFF, "+more = 1"], [*DIFF[:3], *DIFF[3:5], "?b", DIFF[6]],
    ["--- /dev/null", *DIFF[1:]], [DIFF[0], "+++ b/core_os/other.py", *DIFF[2:]], ["rename from a", "rename to b"],
    [*DIFF[:2], "@@ -1,3 +1,2 @@", *DIFF[3:]],
])
def test_malformed_diff(diff):
    assert any(x.startswith("DIFF:") for x in v.validate_entry(entry(diff=diff)))


@pytest.mark.parametrize("rule", [r for r in LEAKS if r not in ("phone", "assigned_secret")])
def test_added_leak_is_caught_without_showing_it(rule):
    problems = v.validate_entry(entry(diff=[*DIFF[:5], "+b = '" + LEAKS[rule] + "'", DIFF[6]]))
    assert problems
    assert LEAKS[rule] not in str(problems)


@pytest.mark.parametrize("name", ["password", "API_KEY", "client_secret"[7:], "'token'"])
def test_quoted_secret_value_is_caught(name):
    assert v.text_violations(f"{name} = " + repr("hunter2" * 2)) == ["SECRET:assigned_secret"]
    assert v.text_violations(f"{name} = make_it(value)") == []


def test_removing_a_leak_is_allowed():
    assert v.validate_entry(entry(diff=[*DIFF[:4], "-b = '" + MAIL + "'", *DIFF[5:]])) == []


@pytest.mark.parametrize("text", ["see " + HOST, "ask " + MAIL])
def test_prose_is_checked_too(text):
    assert v.validate_entry(entry(root_cause=text)) and v.validate_entry(entry(fix=text))


@pytest.mark.parametrize("line", [
    "x = ast.Call", "import os.path", "url = 'https://api.example/x'", "a@b.example.com", "node.func.attr", "self.id",
])
def test_ordinary_code_is_not_a_domain(line):
    assert v.text_violations(line) == []


@pytest.mark.parametrize("bad", [
    None, [], {}, {**entry(), "extra": 1}, {k: x for k, x in entry().items() if k != "fix"}, entry(diff=[]), entry(diff="text"),
    entry(diff=[1]), entry(paths=[]), entry(owner_pr="6"), entry(root_cause=""), entry(resolved_when=[]),
])
def test_wrong_shape(bad):
    assert v.validate_entry(bad)


def test_apply_changes_only_the_hunk():
    [patch] = v.parse_diff(DIFF)
    assert v.apply_to_text(patch, "a = 1\nb = 2\nc = 4\nd\n") == "a = 1\nb = 3\nc = 4\nd\n"
    assert v.apply_to_text(patch, "a = 1\nb = 2\nc = 4") == "a = 1\nb = 3\nc = 4"


@pytest.mark.parametrize("text", ["", "a = 1\nb = 9\nc = 4\n", "\na = 1\nb = 2\nc = 4\n", "a = 1\nb = 3\nc = 4\n"])
def test_apply_refuses_other_text(text):
    with pytest.raises(v.PatchError):
        v.apply_to_text(v.parse_diff(DIFF)[0], text)
