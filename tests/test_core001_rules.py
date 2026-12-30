"""CORE-001: repo bootstrap, 4-file memory kit, PR rules gate."""
import importlib.util
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_rules(root):
    spec = importlib.util.spec_from_file_location("rules", ROOT / "tools" / "check_pr_rules.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = root
    return mod


def errors_for(root):
    mod = load_rules(root)
    errs = []
    mod.check(errs)
    return errs


def test_repo_passes_its_own_gate():
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "check_pr_rules.py")], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout


def test_memory_kit_sizes():
    assert len((ROOT / "CLAUDE.md").read_text().splitlines()) < 60
    assert len((ROOT / "STATE.md").read_text().splitlines()) < 80
    for name in ("ARCHITECTURE.md", "CHANGELOG.md", ".gitignore", ".github/workflows/ci.yml"):
        assert (ROOT / name).is_file()
    ignore = (ROOT / ".gitignore").read_text()
    for pat in (".env", "*.pem", "*.csv", "node_modules/", ".dev.vars"):
        assert pat in ignore


def _copy(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".pytest_cache"))
    return dst


def test_gate_catches_violations(tmp_path):
    repo = _copy(tmp_path)
    assert errors_for(repo) == []
    (repo / "STATE.md").write_text("merged at 3f9a1c2b7d4e5f60718293a4b5c6d7e8f9012345\n")
    (repo / "CLAUDE.md").write_text("x\n" * 61)
    (repo / "core_os" / "evil.py").write_text(
        'SQL = "UPDATE mbc_jobs SET state = \'QUEUED\' WHERE job_id = %s"\nprovider.send(job, k)\n')
    (repo / "tests" / "test_evil.py").write_text("import pytest\n@pytest.mark." + "skip\ndef test_x(): pass\n")
    (repo / "apps" / "eac-worker" / "test" / "evil.test.ts").write_text("it." + "only('x', () => {});\n")
    (repo / "migrations" / "002_bad.sql").write_text("CREATE TABLE foo (id int);\nDROP TABLE bar;\n")
    (repo / "config.py").write_text('ROOT_MASTER_KEY_V1 = "' + "A" * 43 + '="\n')
    (repo / ".env").write_text("X=1\n")
    errs = " | ".join(errors_for(repo))
    for rule in ("R1 CLAUDE.md", "R2", "R6", "R7", "R5 skip/xfail/only/todo marker in tests/test_evil.py",
                 "R5 skip/xfail/only/todo marker in apps/eac-worker/test/evil.test.ts",
                 "R4 002_bad.sql: CREATE without", "R4 002_bad.sql: destructive", "R3 hard-coded key value",
                 "R3 secret-like file tracked: .env"):
        assert rule in errs, rule


def test_gate_requires_sqlite_do_and_no_kv(tmp_path):
    repo = _copy(tmp_path)
    wr = repo / "apps" / "eac-worker" / "wrangler.toml"
    wr.write_text(wr.read_text().replace("new_sqlite_classes", "new_classes") + "\n[[kv_namespaces]]\nbinding='K'\n")
    errs = " | ".join(errors_for(repo))
    assert "SQLite" in errs and "KV binding" in errs
