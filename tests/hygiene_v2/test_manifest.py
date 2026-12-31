"""The sanitization plan: read-only here, exact and all-or-nothing on a clean export."""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from tests.hygiene_v2 import manifest, rules

ROOT = Path(__file__).resolve().parents[2]
FILES = (*manifest.TARGETS, manifest.GITIGNORE)
DOMAIN = "acme-prod.io"
AT = "@"
COMMITTED = json.loads(manifest.MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture()
def fake_domain(monkeypatch):
    monkeypatch.setattr(rules, "PRODUCTION_DOMAINS", {hashlib.sha256(DOMAIN.encode()).hexdigest()})


@pytest.fixture()
def export(tmp_path):
    """A small clean export with one leak per file, plus the plan for it."""
    texts = {"CLAUDE.md": f"# x\n  {DOMAIN} + DNS, more\n", "core_os/inbound/return_loop.py": f"S = '{DOMAIN}/a10'\r\nT = 1\r\n",
             "tests/test_core007_inbound_outbox.py": f"assert s == '{DOMAIN}/a10'", ".gitignore": "*.db\nbackups/\n"}
    for path, text in texts.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes(text.encode())
    return tmp_path


def read(root, path):
    return (root / path).read_bytes().decode()


@pytest.mark.parametrize("path", FILES)
def test_committed_plan_cleans_the_real_file(path):
    """Runs on the text in memory: the repo file itself is never written."""
    before = (ROOT / path).read_text(encoding="utf-8")
    live = manifest.plan_lines(path, before)
    planned = {e["line_sha256"]: e["edits"] for e in COMMITTED["files"].get(path, [])}
    assert all(planned.get(e["line_sha256"]) == e["edits"] for e in live), "leak without a plan: run `manifest plan`"
    after = manifest.patch_text(path, before, live)
    assert rules.scan_text(path, after) == []
    assert len(after.splitlines()) == len(before.splitlines())
    assert (ROOT / path).read_text(encoding="utf-8") == before


def test_committed_plan_covers_only_the_allowed_files_and_reserved_names():
    assert set(COMMITTED["files"]) <= set(FILES)  # public repo is already clean: nothing left to plan
    for path, lines in COMMITTED["files"].items():
        for edit in (e for line in lines for e in line["edits"]):
            if path == ".gitignore":
                assert edit["replacement"] in ("/backups/", "/dumps/")
            else:
                assert rules.is_reserved(edit["replacement"].split(AT)[-1])


def test_code_and_its_test_get_the_same_new_name(fake_domain, export):
    planned = manifest.plan(export)["files"]
    new = [planned[p][0]["edits"][0]["replacement"] for p in manifest.TARGETS[1:]]
    assert new[0] == new[1]


def test_plan_file_reveals_nothing():
    assert rules.scan_text("patch_manifest.json", manifest.MANIFEST.read_text(encoding="utf-8")) == []


def test_plan_is_deterministic_and_writes_nothing(fake_domain, export):
    before = {p: read(export, p) for p in FILES}
    assert manifest.render(manifest.plan(export)) == manifest.render(manifest.plan(export))
    assert {p: read(export, p) for p in FILES} == before


def test_apply_changes_only_the_planned_text(fake_domain, export):
    assert manifest.apply(export, manifest.plan(export)) == list(FILES)
    assert read(export, "CLAUDE.md") == "# x\n  core-ops.example + DNS, more\n"
    assert read(export, "core_os/inbound/return_loop.py") == "S = 'core-ops.example/a10'\r\nT = 1\r\n"
    assert read(export, "tests/test_core007_inbound_outbox.py") == "assert s == 'core-ops.example/a10'"
    assert read(export, ".gitignore") == "*.db\n/backups/\n"
    assert manifest.plan(export)["files"] == {}


def test_apply_still_works_when_other_lines_moved(fake_domain, export):
    plan = manifest.plan(export)
    (export / "CLAUDE.md").write_text("new line\n" + read(export, "CLAUDE.md"))
    manifest.apply(export, plan)
    assert DOMAIN not in read(export, "CLAUDE.md")


@pytest.mark.parametrize("change", ["edited", "duplicated", "missing", "symlink"])
def test_apply_is_all_or_nothing(fake_domain, export, change):
    plan = manifest.plan(export)
    last = export / ".gitignore"
    if change == "edited":
        last.write_text("*.db\nbackups/ # x\n")
    elif change == "duplicated":
        last.write_text("backups/\nbackups/\n")
    elif change == "missing":
        last.unlink()
    else:
        shutil.move(last, export / "real")
        last.symlink_to(export / "real")
    first = read(export, "CLAUDE.md")
    with pytest.raises(manifest.ManifestError):
        manifest.apply(export, plan)
    assert read(export, "CLAUDE.md") == first


def test_apply_twice_is_refused(fake_domain, export):
    plan = manifest.plan(export)
    manifest.apply(export, plan)
    with pytest.raises(manifest.ManifestError, match="changed since the plan"):
        manifest.apply(export, plan)


@pytest.mark.parametrize("kind", ["folder", "worktree-file", "parent"])
def test_apply_refuses_a_git_checkout(fake_domain, export, kind):
    plan = manifest.plan(export)
    target = export
    if kind == "folder":
        (export / ".git").mkdir()
    elif kind == "worktree-file":
        (export / ".git").write_text("gitdir: elsewhere")
    else:
        (export / ".git").mkdir()
        target = export / "core_os"
    with pytest.raises(manifest.ManifestError, match="git checkout"):
        manifest.apply(target, plan)


def test_apply_refuses_this_repo():
    with pytest.raises(manifest.ManifestError, match="git checkout"):
        manifest.apply(ROOT, COMMITTED)


@pytest.mark.parametrize("path", ["core_os/upe.py", "../outside.txt", "/etc/hosts"])
def test_apply_refuses_unplanned_paths(fake_domain, export, path):
    plan = copy.deepcopy(manifest.plan(export))
    plan["files"][path] = []
    with pytest.raises(manifest.ManifestError, match="not a planned file"):
        manifest.apply(export, plan)


@pytest.mark.parametrize(("line", "result"), [
    (f"api.{DOMAIN}", "core-ops.example"),
    (f"{DOMAIN} and {DOMAIN}", "core-ops.example and core-ops.example"),
    (f"mail me{AT}{DOMAIN} now", f"mail owner{AT}example.com now"),
    (f"some.person{AT}gmail.com", f"owner{AT}example.com"),
])
def test_replacements(fake_domain, line, result):
    assert manifest.patch_text("CLAUDE.md", line, manifest.plan_lines("CLAUDE.md", line)) == result


def test_identical_lines_are_all_patched(fake_domain):
    text = f"{DOMAIN}\nkeep\n{DOMAIN}\n"
    assert manifest.patch_text("CLAUDE.md", text, manifest.plan_lines("CLAUDE.md", text)) == \
        "core-ops.example\nkeep\ncore-ops.example\n"


def test_command_line_exit_codes(tmp_path, capsys):
    assert manifest.main(["plan"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == 1
    assert manifest.main(["apply", str(ROOT)]) == 1
    assert manifest.main(["apply", str(tmp_path / "nothing")]) == 1
    assert manifest.main([]) == 2
