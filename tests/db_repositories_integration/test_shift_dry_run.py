"""The harness on small local git repos, with real git and a real nested pytest."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from core_os.integration_harness.shift_dry_run import ShiftDryRun

from .run_shift_dry_run import SubprocessRunner

BAD_TEST = '''def test_leaks():
    assert False, "Leak gate failed:\\n - tests/x.py:42 [email] fingerprint=aa\\n - tests/x.py:43 [email] fingerprint=bb"
'''


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", *args], cwd=cwd, check=True,
                   capture_output=True)


@pytest.fixture()
def origin(tmp_path):
    repo = tmp_path / "origin"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")

    def branch(name, files):
        git(repo, "checkout", "-q", "-B", name, "main")
        commit(files)
        git(repo, "checkout", "-q", "main")

    def commit(files):
        for path, text in files.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text(text)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "x")
    commit({"requirements.txt": "pytest>=8\n", "shared.txt": "base\n", "test_base.py": "def test_ok():\n    pass\n"})
    return repo, branch


@pytest.fixture()
def out():
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        yield Path(folder) / "run"


def dry_run(repo, out, **kwargs):
    return ShiftDryRun(SubprocessRunner(), str(repo), out, protected=kwargs.get("protected", repo), python=sys.executable)


def test_clean_merge(origin, out):
    repo, branch = origin
    branch("feat/c1-one", {"one/a.py": "A = 1\n", "api/requirements.txt": "fastapi>=0.115,<1\n"})
    branch("feat/d2-two", {"two/test_two.py": "def test_two():\n    pass\n"})
    branch("docs/ignored", {"ignored.txt": "x"})
    m = dry_run(repo, out).execute()
    assert m.clean and list(m.branches) == ["feat/c1-one", "feat/d2-two"]
    assert m.tests == {"passed": 2, "failed": 0, "skipped": 0}
    assert m.root_requirements_to_add == ["fastapi>=0.115,<1"]
    assert json.loads(m.to_json())["clean"] is True and "Clean: **yes**" in m.to_markdown()


def test_conflict_failure_leak_and_shadow_are_listed(origin, out):
    repo, branch = origin
    branch("feat/c1-one", {"shared.txt": "one\n", "pkg.py": "", "pkg/__init__.py": ""})
    branch("feat/c2-two", {"shared.txt": "two\n"})
    branch("feat/d1-three", {"test_leak.py": BAD_TEST})
    status = subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True).stdout
    m = dry_run(repo, out).execute()
    assert m.conflicts == {"feat/c2-two": ["shared.txt"]} and list(m.branches) == ["feat/c1-one", "feat/d1-three"]
    assert m.overlaps == {"shared.txt": ["feat/c1-one", "feat/c2-two"]} and m.shadowed_modules == ["pkg.py"]
    assert m.leaks == [{"file": "tests/x.py", "line": "42", "rule": "email"},
                       {"file": "tests/x.py", "line": "43", "rule": "email"}]
    assert m.failures[0]["test"] == "test_leak::test_leaks" and m.tests["failed"] == 1 and not m.clean
    assert status == subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True).stdout


def test_failure_that_passes_alone_is_marked(origin, out):
    """First run fails and leaves a file behind, the rerun passes. The failure stays on the list."""
    repo, branch = origin
    branch("feat/d1-one", {"test_flaky.py": "import pathlib\n\n\ndef test_once():\n    p = pathlib.Path('ran')\n"
                                            "    seen = p.exists()\n    p.touch()\n    assert seen\n"})
    m = dry_run(repo, out).execute()
    assert m.passes_alone == ["test_flaky::test_once"] and m.tests["failed"] == 1 and not m.clean


def test_mount_step_failures_are_listed_separately(origin, out):
    repo, branch = origin
    count = "import pathlib\n\n\ndef test_count():\n    assert len(list(pathlib.Path('migrations').glob('*'))) == 1\n"
    branch("feat/d1-one", {"migrations/001_a.sql": "SELECT 1;\n", "test_count.py": count})
    branch("feat/c2-two", {"core_os/db_repositories/schema/002_b.sql": "SELECT 2;\n"})
    m = dry_run(repo, out).execute()
    assert m.failures == [] and m.failures_after_mount == ["test_count::test_count"] and not m.clean


def test_refuses_unsafe_folders(origin, out, tmp_path):
    repo, _ = origin
    with pytest.raises(ValueError, match="temp folder"):
        dry_run(repo, Path.home() / "x")
    with pytest.raises(ValueError, match="temp folder"):
        dry_run(repo, out, protected=out.parent)
    out.mkdir()
    (out / "file").write_text("mine")
    with pytest.raises(ValueError, match="empty"):
        dry_run(repo, out)


def test_broken_remote_and_no_branches_are_errors(origin, out, tmp_path):
    assert dry_run(tmp_path / "missing", out).execute().errors == ["clone failed"]
    with tempfile.TemporaryDirectory(dir="/tmp") as other:
        m = dry_run(origin[0], Path(other) / "run").execute()
    assert m.errors == ["no open worker branches found"] and not m.clean

