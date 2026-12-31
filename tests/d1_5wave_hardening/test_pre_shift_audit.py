"""Wave 3: pre-shift audit (CLAUDE.md readiness, hygiene, path boundaries) and the scrubber.
Leak fixtures are assembled at run time, so this file itself scans clean."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from core_os.hardening_gates import pre_shift_audit as psa
from core_os.hardening_gates.audit_rules import host_allowed, scan_text
from core_os.hardening_gates.scrubber import is_clean, safe_alert, scrub, scrub_text

REPO = Path(psa.__file__).resolve().parents[2]
AT = "@"


def tree(root: Path) -> Path:
    (root / "core_os" / "spam_linter").mkdir(parents=True)
    (root / "core_os" / "hardening_gates").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# router\nDocs live at https://example.com/docs.\n")
    (root / "core_os" / "__init__.py").write_text("")
    (root / "core_os" / "errors.py").write_text("class CoreOSError(Exception):\n    pass\n")
    (root / "core_os" / "spam_linter" / "a.py").write_text("import re\nfrom ..errors import CoreOSError\n")
    (root / "core_os" / "hardening_gates" / "b.py").write_text(
        "from __future__ import annotations\nfrom .. import secret_broker\nfrom ..spam_linter import a\n"
        "from cryptography.hazmat.primitives import hashes\n")
    return root


def rules(report):
    return {(f["check"], f["rule"]) for f in report["findings"]}


def test_clean_tree_is_ready(tmp_path):
    r = psa.build_report(tree(tmp_path))
    assert r["verdict"] == psa.READY and r["claude_md_ready"] and r["findings"] == []


def test_claude_md_real_domain_blocks_and_is_flagged(tmp_path):
    root = tree(tmp_path)
    (root / "CLAUDE.md").write_text("Untouched: live-site" + ".com + DNS\n")
    r = psa.build_report(root)
    assert r["verdict"] == psa.BLOCKED and not r["claude_md_ready"]
    assert r["findings"] == [{"check": "claude_md", "rule": "domain:real", "path": "CLAUDE.md", "line": 1}]


def test_missing_claude_md_blocks(tmp_path):
    root = tree(tmp_path)
    (root / "CLAUDE.md").unlink()
    assert ("claude_md", "missing") in rules(psa.build_report(root))


@pytest.mark.parametrize("content,rule", [
    ("key = '" + "gh" + "p_" + "A" * 30 + "'\n", "secret"),
    ("-----BEGIN " + "PRIVATE KEY-----\n", "secret"),
    ("dsn = 'postgresql" + "://u:" + "longpass1" + "@db.internal/x'\n", "secret"),
    ("ROOT_MASTER" + "_KEY = '" + "Q" * 44 + "'\n", "secret"),
    ("auth: Bear" + "er abc123def456ghi789jkl0\n", "secret"),
    ("owner = 'lee" + AT + "realmail.com'\n", "pii:email"),
    ("call +44 20" + " 7946 0958\n", "pii:phone"),
    ("call 98765" + "43210\n", "pii:phone"),
    ("see https://" + "client-portal.co" + ".in/x\n", "domain:real"),
])
def test_hygiene_findings(tmp_path, content, rule):
    root = tree(tmp_path)
    (root / "core_os" / "spam_linter" / "leak.py").write_text(content)
    r = psa.build_report(root)
    assert ("hygiene", rule) in rules(r) and r["verdict"] == psa.BLOCKED
    assert content.strip()[-10:] not in json.dumps(r)


def test_deny_terms_come_from_runtime_only(tmp_path):
    root = tree(tmp_path)
    (root / "README.md").write_text("Owner: Jane Founder\n")
    assert psa.build_report(root)["verdict"] == psa.READY
    r = psa.build_report(root, ["jane founder"])
    assert ("claude_md", "deny_term") in rules(r) and "Jane" not in json.dumps(r)


@pytest.mark.parametrize("code,rule", [
    ("import socket\n", "forbidden_import"), ("import subprocess\n", "forbidden_import"),
    ("from urllib import request\n", "forbidden_import"), ("from ..runtime import sandbox\n", "cross_boundary"),
    ("from core_os.inbound import x\n", "cross_boundary"), ("import requests\n", "forbidden_import"),
    ("import yaml\n", "unlisted_dependency"), ("def broken(:\n", "syntax_error"),
])
def test_boundary_violations(tmp_path, code, rule):
    root = tree(tmp_path)
    (root / "core_os" / "spam_linter" / "bad.py").write_text(code)
    assert ("boundaries", rule) in rules(psa.build_report(root))


def test_spam_linter_may_not_import_hardening_gates(tmp_path):
    root = tree(tmp_path)
    (root / "core_os" / "spam_linter" / "bad.py").write_text("from ..hardening_gates import scrubber\n")
    assert ("boundaries", "cross_boundary") in rules(psa.build_report(root))


def test_audit_fails_closed_on_internal_error(tmp_path, monkeypatch):
    monkeypatch.setattr(psa, "check_boundaries", lambda root: (_ for _ in ()).throw(OSError("disk")))
    r = psa.build_report(tree(tmp_path))
    assert r["verdict"] == psa.BLOCKED and rules(r) == {("audit", "error:OSError")}


def test_cli_exit_codes(tmp_path, capsys):
    root = tree(tmp_path)
    assert psa.main(["--root", str(root), "--format", "json"], env={}) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "READY"
    deny = tmp_path / "deny.txt"
    deny.write_text("router\n")
    assert psa.main(["--root", str(root), "--deny-file", str(deny)], env={}) == 1
    assert "BLOCKED" in capsys.readouterr().out
    assert psa.main(["--root", str(root)], env={"SHIFT_DENY_TERMS": "docs live"}) == 1


def test_cli_runs_as_module(tmp_path):
    root = tree(tmp_path)
    p = subprocess.run([sys.executable, "-m", "core_os.hardening_gates.pre_shift_audit", "--root", str(root)],
                       cwd=REPO, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and "READY" in p.stdout


def test_real_repo_boundaries_are_clean():
    assert psa.check_boundaries(REPO) == []


def test_new_files_in_this_repo_have_zero_hygiene_findings():
    findings, _ = psa.check_hygiene(REPO, [])
    mine = [f for f in findings if f["path"].startswith(("core_os/spam_linter/", "core_os/hardening_gates/",
                                                         "tests/d1_5wave_hardening/", "docs/handoffs/d1_5wave"))]
    assert mine == []


@pytest.mark.parametrize("host,ok", [("example.com", True), ("api.example.org", True), ("svc.test", True),
                                     ("x.example", True), ("github.com", True), ("evil-github.com", False),
                                     ("github.com.evil.io", False), ("realcompany.in", False)])
def test_host_allowlist(host, ok):
    assert host_allowed(host) is ok


@pytest.mark.parametrize("line", ["version 0.2.0 - 2026-12-30", '"now_ms": 1800000000000', "\\n@pytest.mark." + "sk" + "ip",
                                  "bearer EAC_SYNC_TOKEN", "phone field is optional", "see RFC 2606"])
def test_no_false_positives(line):
    assert list(scan_text(line, ".md")) == []


def test_scrub_text_and_structures():
    leak = {"email": "lee" + AT + "realmail.com", "nested": [{"password": "hunter2"}, "call +44 20" + " 7946 0958"],
            "dsn": "postgresql" + "://u:" + "pw987654" + "@db/x", "note": "token=" + "z" * 24, "ok": 3, "flag": True,
            "big": 98765 * 100000 + 43210}
    out = scrub(leak)
    assert out["email"] == "[EMAIL]" and out["nested"][0] == {"password": "[REDACTED]"}
    assert out["nested"][1] == "call [PHONE]" and "pw987654" not in out["dsn"] and out["note"] == "token=[SECRET]"
    assert out["ok"] == 3 and out["flag"] is True and out["big"] == "[PHONE]"
    assert leak["email"].startswith("lee")  # input not mutated
    assert is_clean({"a": "plain words", "n": 5}) and not is_clean(leak)
    assert scrub_text("nothing here") == "nothing here"


def test_safe_alert_scrubs_before_the_sink():
    got = []

    class Sink:
        def emit(self, event):
            got.append(event)

    safe_alert(Sink(), {"msg": "owner lee" + AT + "realmail.com", "secret": "x"})
    assert got == [{"msg": "owner [EMAIL]", "secret": "[REDACTED]"}]


def test_deep_structures_are_truncated_not_crashing():
    deep: dict = {}
    cur = deep
    for _ in range(40):
        cur["d"] = {}
        cur = cur["d"]
    assert "[TRUNCATED]" in json.dumps(scrub(deep))
