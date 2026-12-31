from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from core_os.public_export_verifier import domains
from core_os.public_export_verifier import export_scorecard as sc
from core_os.public_export_verifier import snapshot as sn
from core_os.public_export_verifier.fix_manifest import load

from .samples import AT, DOT
from .test_patch_specs import before_and_after

OWN = "acme-prod" + DOT + "io"  # stands in for the real domain
NOREPLY = "1+bot" + AT + "users.noreply.github.com"
PERSONAL = "some.person" + AT + "gmail" + DOT + "com"
SHA = "ab" * 20
CI = 'env:\n  HYGIENE_PUBLIC_STRICT: "1"\nrun: python -m pytest tests/hygiene_v2/ -q\n'
REPORT = '<testsuites><testsuite tests="203" failures="0" errors="0" skipped="0"/></testsuites>'


@pytest.fixture(autouse=True)
def stand_in_domain(monkeypatch):
    monkeypatch.setattr(domains, "PRODUCTION", frozenset({hashlib.sha256(OWN.encode()).hexdigest()}))


def good_files() -> dict[str, str]:
    files = {p: "source = 'core-ops.example/a10'\n" for p in sc.PATCH_TARGETS}
    files.update({p: "x = 1\n" for p in sc.HYGIENE_V2})
    files.update({".gitignore": "*.db\n/dumps/\n/backups/\n", sc.WORKFLOW: CI})
    for fix in load():
        files.update(before_and_after(fix)[1])
    return files


def good(**changes) -> sn.ExportSnapshot:
    base = sn.ExportSnapshot(good_files(), (sn.Commit(SHA, (), NOREPLY, NOREPLY),), (203, 0))
    return replace(base, **changes)


def without(path):
    return good(files={k: t for k, t in good_files().items() if k != path})


def with_file(path, text):
    return good(files={**good_files(), path: text})


def blockers(snap) -> list[str]:
    return json.loads(sc.to_json(sc.score(snap)))["blockers"]


def test_complete_export_is_go():
    lines = sc.score(good())
    assert (sc.verdict(lines), blockers(good())) == ("GO", [])
    assert len(lines) == 17


def test_nothing_given_is_no_go_on_every_line():
    lines = sc.score(sn.ExportSnapshot({}))
    assert sc.verdict(lines) == "NO_GO" and not any(x.passed for x in lines)
    assert sc.verdict([]) == "NO_GO"


@pytest.mark.parametrize("path", sc.PATCH_TARGETS)
@pytest.mark.parametrize("text", [OWN, f"a\nx = '{OWN}/a10'", "https" + "://api." + OWN.upper(), "me" + AT + OWN])
def test_uncleaned_domain_in_a_legacy_file(path, text):
    assert blockers(with_file(path, text)) == [f"DOMAIN_CLEAN:{path}"]


@pytest.mark.parametrize("path", sc.PATCH_TARGETS)
def test_missing_legacy_file_is_not_taken_as_clean(path):
    assert blockers(without(path)) == [f"DOMAIN_CLEAN:{path}"]


def test_domain_anywhere_else_is_caught_and_not_printed():
    snap = with_file("docs/a.md", f"see {OWN}")
    assert blockers(snap) == ["DOMAIN_CLEAN:everything else"]
    assert OWN not in sc.to_json(sc.score(snap)) + sc.to_markdown(sc.score(snap))


@pytest.mark.parametrize(("text", "names"), [
    ("backups/\n/dumps/\n", ["backups"]), ("/backups/\nbackups/\n/dumps/\n", ["backups"]), ("/dumps/\n", ["backups"]),
    ("# /backups/\n/dumps/\n", ["backups"]), ("/backups/\ndumps/\n", ["dumps"]), ("", ["backups", "dumps"]),
])
def test_gitignore_anchor(text, names):
    assert blockers(with_file(".gitignore", text)) == [f"GITIGNORE_ANCHORED:/{n}/" for n in names]


@pytest.mark.parametrize(("commits", "codes"), [
    (None, ["HISTORY_SINGLE_COMMIT", "HISTORY_ORPHAN", "HISTORY_NOREPLY_ONLY"]),
    ((), ["HISTORY_SINGLE_COMMIT", "HISTORY_ORPHAN", "HISTORY_NOREPLY_ONLY"]),
    ((sn.Commit(SHA, ("cd" * 20,), NOREPLY, NOREPLY),), ["HISTORY_ORPHAN"]),
    ((sn.Commit(SHA, ("cd" * 20,), NOREPLY, NOREPLY), sn.Commit("cd" * 20, (), NOREPLY, NOREPLY)),
     ["HISTORY_SINGLE_COMMIT", "HISTORY_ORPHAN"]),
    ((sn.Commit(SHA, (), NOREPLY, NOREPLY), sn.Commit("cd" * 20, (), NOREPLY, NOREPLY)), ["HISTORY_SINGLE_COMMIT"]),
    ((sn.Commit(SHA, (), PERSONAL, NOREPLY),), ["HISTORY_NOREPLY_ONLY"]),
    ((sn.Commit(SHA, (), NOREPLY, PERSONAL),), ["HISTORY_NOREPLY_ONLY"]),
    ((sn.Commit(SHA, (), "me" + AT + "company" + DOT + "co", NOREPLY),), ["HISTORY_NOREPLY_ONLY"]),
    ((sn.Commit(SHA, (), "", ""),), ["HISTORY_NOREPLY_ONLY"]),
    ((sn.Commit(SHA, (), NOREPLY + DOT + "evil" + DOT + "io", NOREPLY),), ["HISTORY_NOREPLY_ONLY"]),
])
def test_history(commits, codes):
    snap = good(commits=commits)
    assert blockers(snap) == codes
    assert PERSONAL not in sc.to_json(sc.score(snap)) + sc.to_markdown(sc.score(snap))


@pytest.mark.parametrize("path", ["tests/hygiene/scanner.py", "tests/hygiene/__init__.py", "tests/hygiene/sub/x.py"])
def test_old_gate_must_be_retired(path):
    assert blockers(with_file(path, "")) == ["HYGIENE_V1_RETIRED"]


@pytest.mark.parametrize("path", sc.HYGIENE_V2)
def test_new_gate_must_be_complete(path):
    assert blockers(without(path)) == ["HYGIENE_V2_PRESENT"]


@pytest.mark.parametrize("text", [
    "", CI.replace('"1"', '"0"'), CI.replace("  HYGIENE", "  # HYGIENE"), CI.replace("run:", "# run:"),
    CI.replace("hygiene_v2", "hygiene"), CI.replace('"1"', "1"),
])
def test_strict_mode_must_be_on_in_ci(text):
    assert blockers(with_file(sc.WORKFLOW, text)) == ["HYGIENE_STRICT_IN_CI"]


@pytest.mark.parametrize("run", [None, (0, 0), (203, 1)])
def test_strict_run_must_be_proven(run):
    assert blockers(good(hygiene_run=run)) == ["HYGIENE_STRICT_RUN"]


@pytest.mark.parametrize("fix", load(), ids=lambda e: e["id"])
def test_each_open_cross_pr_fix_blocks(fix):
    snap = good(files={**good_files(), **before_and_after(fix)[0]})
    assert blockers(snap) == [f"CROSS_PR:{fix['id']}"]
    assert fix["cause_at"] in sc.to_markdown(sc.score(snap))


def test_output_is_deterministic():
    turned = good(files=dict(reversed(good_files().items())))
    assert sc.to_json(sc.score(turned)) == sc.to_json(sc.score(good()))
    assert sc.to_markdown(sc.score(turned)).startswith("# Public export: GO\n")


def test_git_log_reader():
    text = f"{SHA}\t{'cd' * 20} {'ef' * 20}\t{PERSONAL.upper()}\t{NOREPLY}\n"
    assert sn.parse_git_log(text) == (sn.Commit(SHA, ("cd" * 20, "ef" * 20), PERSONAL, NOREPLY),)
    assert sn.parse_git_log("") == ()


@pytest.mark.parametrize("text", ["x", f"{SHA} {NOREPLY}", f"{SHA}\t\t{NOREPLY}", f"short\t\t{NOREPLY}\t{NOREPLY}", "\n"])
def test_git_log_in_another_format_is_refused(text):
    with pytest.raises(sn.SnapshotReadError):
        sn.parse_git_log(text)


@pytest.mark.parametrize(("text", "result"), [
    (REPORT, (203, 0)), ('<testsuite tests="3" failures="1" errors="1" skipped="1"/>', (3, 3)), ("<testsuites/>", (0, 0)),
])
def test_junit_reader(text, result):
    assert sn.parse_junit(text) == result


@pytest.mark.parametrize("text", ["", "<a", '<testsuite tests="x"/>', "<!DOCTYPE a><testsuite/>"])
def test_unreadable_junit_is_refused(text):
    with pytest.raises(sn.SnapshotReadError):
        sn.parse_junit(text)


def write(root, files):
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")


def test_command_line(tmp_path, capsys):
    export, log, report = tmp_path / "e", tmp_path / "log", tmp_path / "r.xml"
    write(export, {**good_files(), ".git/config": OWN, "node_modules/x.js": OWN})
    log.write_text(f"{SHA}\t\t{NOREPLY}\t{NOREPLY}\n")
    report.write_text(REPORT)
    args = [str(export), str(log), str(report)]
    assert sc.main(args) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "GO"
    write(export, {"docs/a.md": OWN})
    before = {p: p.read_bytes() for p in export.rglob("*") if p.is_file()}
    assert sc.main([*args, "--markdown"]) == 1
    assert "NO_GO" in capsys.readouterr().out
    assert {p: p.read_bytes() for p in export.rglob("*") if p.is_file()} == before
    log.write_text("not a log")
    assert sc.main(args) == 1
    assert sc.main([str(export), str(tmp_path / "none"), str(report)]) == 1
    assert sc.main([]) == 2


def test_link_in_the_export_is_refused(tmp_path):
    (tmp_path / "link").symlink_to("/etc/hostname")
    with pytest.raises(sn.SnapshotReadError, match="is a link"):
        sn.read_files(tmp_path)
