"""Master Shift readiness: READY on a clean tree, fail-closed BLOCKED on each injected problem.
Fixture secrets are assembled at run time so this file itself stays clean."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from core_os.release_ops import shift_readiness as sr
from core_os.release_ops.import_health import check_imports
from core_os.release_ops.patterns import host_allowed, scan_text

CLEAN_REPORT = "# D9 handoff\n- Branch: feat/x\n- Tests: 12 passed, 0 failed, 0 skipped, 0 xfailed\n"


def make_tree(root: Path) -> Path:
    (root / "docs" / "handoffs").mkdir(parents=True)
    (root / "docs" / "handoffs" / "d9_report.md").write_text(CLEAN_REPORT)
    pkg = root / "core_os"
    (pkg / "sub").mkdir(parents=True)
    (pkg / "__init__.py").write_text('"""pkg"""\n')
    (pkg / "errors.py").write_text("class Boom(Exception):\n    pass\n")
    (pkg / "sub" / "__init__.py").write_text("")
    (pkg / "sub" / "mod.py").write_text("from ..errors import Boom\nfrom core_os import errors\nimport os\n")
    (root / "README.md").write_text("Docs at https://example.com and user@example.org.\n")
    return root


def verdict(root: Path, terms=()):
    return sr.build_report(root, terms)


def rules(report):
    return {v["rule"] for v in report["violations"]}


def test_clean_tree_is_ready(tmp_path):
    report = verdict(make_tree(tmp_path))
    assert report["verdict"] == sr.READY and report["violations"] == []
    assert report["stats"] == {"files_scanned": 6, "handoff_reports": 1}


@pytest.mark.parametrize("content,rule", [
    ("token = '" + "gh" + "p_" + "A" * 36 + "'\n", "secret:github_token"),
    ("-----BEGIN " + "RSA PRIVATE KEY-----\n", "secret:private_key"),
    ("AK" + "IA" + "B" * 16 + "\n", "secret:aws_key"),
    ("url = 'postgres" + "://app:" + "s3cretpass" + "@db.internal:5432/x'\n", "secret:db_url_password"),
    ("ROOT_MASTER" + "_KEY = '" + "Q" * 44 + "'\n", "secret:hardcoded_key"),
    ("owner: someone" + "@" + "realcompany.com\n", "pii:email"),
    ("call +91 " + "98" + "76543210\n", "pii:phone"),
    ("see https://" + "client-portal.co" + ".in/login\n", "domain:internal"),
])
def test_injected_problem_blocks(tmp_path, content, rule):
    root = make_tree(tmp_path)
    (root / "core_os" / "leak.py").write_text(content)
    report = verdict(root)
    assert report["verdict"] == sr.BLOCKED and rule in rules(report)
    hit = next(v for v in report["violations"] if v["rule"] == rule)
    assert hit["path"] == "core_os/leak.py" and hit["line"] == 1
    assert content.strip()[-12:] not in json.dumps(report)  # matched text never reported


def test_bare_internal_domain_in_docs_and_deny_terms(tmp_path):
    root = make_tree(tmp_path)
    (root / "NOTES.md").write_text("Hosted on acme" + "-studio.com\nOwner: Jane Founder\n")
    report = verdict(root, ["jane founder"])
    assert {"domain:internal", "deny_term"} <= rules(report)
    assert "Jane" not in json.dumps(report)


def test_env_file_is_blocked(tmp_path):
    root = make_tree(tmp_path)
    (root / ".env").write_text("X=1\n")
    assert "secret:env_or_key_file" in rules(verdict(root))


@pytest.mark.parametrize("report_text,rule", [
    (None, "handoff:none"),
    ("# handoff\nno details\n", "handoff:incomplete"),
    ("- Branch: feat/x\n- 10 passed, 2 failed\n", "handoff:failing_tests"),
    ("- Branch: feat/x\n- 10 passed, 1 skipped\n", "handoff:failing_tests"),
])
def test_handoff_rules(tmp_path, report_text, rule):
    root = make_tree(tmp_path)
    target = root / "docs" / "handoffs" / "d9_report.md"
    if report_text is None:
        target.unlink()
    else:
        target.write_text(report_text)
    assert rule in rules(verdict(root))


@pytest.mark.parametrize("code,rule", [
    ("def broken(:\n", "import:syntax_error"),
    ("from .nothing_here import x\n", "import:missing_module"),
    ("from .errors import NotDefined\n", "import:missing_name"),
    ("from ....too_far import x\n", "import:missing_module"),
])
def test_import_health(tmp_path, code, rule):
    root = make_tree(tmp_path)
    (root / "core_os" / "bad.py").write_text(code)
    assert rule in rules(verdict(root))


def test_import_health_accepts_submodules_and_dynamic_packages(tmp_path):
    root = make_tree(tmp_path)
    (root / "core_os" / "dyn.py").write_text("globals().update({'made': 1})\n")
    (root / "core_os" / "user.py").write_text("from .dyn import made\nfrom .sub import mod\nimport core_os.sub.mod\n")
    assert list(check_imports(root)) == []


def test_this_repository_imports_are_healthy():
    root = Path(sr.__file__).resolve().parents[2]
    assert list(check_imports(root)) == []


def test_scan_crash_fails_closed(tmp_path, monkeypatch):
    root = make_tree(tmp_path)

    def boom(*a, **k):
        raise OSError("disk gone")

    monkeypatch.setattr(sr, "check_hygiene", boom)
    report = verdict(root)
    assert report["verdict"] == sr.BLOCKED and rules(report) == {"scan_error:OSError"}


def test_cli_exit_codes_and_formats(tmp_path, capsys):
    root = make_tree(tmp_path)
    assert sr.main(["--root", str(root), "--format", "json"], env={}) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "READY"
    deny = tmp_path / "deny.txt"
    deny.write_text("example\n")
    assert sr.main(["--root", str(root), "--deny-file", str(deny)], env={}) == 1
    assert capsys.readouterr().out.startswith("Master Shift Readiness: BLOCKED")
    assert sr.main(["--root", str(root)], env={"SHIFT_DENY_TERMS": "handoff"}) == 1


def test_cli_runs_as_module(tmp_path):
    import subprocess

    root = make_tree(tmp_path)
    repo = Path(sr.__file__).resolve().parents[2]
    proc = subprocess.run([sys.executable, "-m", "core_os.release_ops.shift_readiness", "--root", str(root)],
                          cwd=repo, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0 and "READY" in proc.stdout


def test_allowed_hosts_and_reserved_tlds():
    assert host_allowed("api.github.com") and host_allowed("svc.test") and host_allowed("x.example")
    assert not host_allowed("github.com.evil.io") and not host_allowed("notgithub.com")
    assert list(scan_text("plain text with nothing", ".md")) == []
