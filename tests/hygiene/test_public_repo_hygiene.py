"""Zero-leak gate: every git-tracked file must be safe to publish.

HYGIENE_PUBLIC_STRICT=1 (set by the public CI) also fails on the leaks already known in the private repo.
All samples below are assembled at run time so this file stays clean under its own scan.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import warnings
from pathlib import Path

import pytest

from tests.hygiene import scanner

ROOT = Path(__file__).resolve().parents[2]
STRICT = os.environ.get("HYGIENE_PUBLIC_STRICT") == "1"
X = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9f"
DOC_ID = "1" + X
AT = "@"


def rules(text: str) -> set[str]:
    return {f.rule for f in scanner.scan_text("some/file.txt", text)}


def test_every_tracked_file_is_publishable():
    count, findings = scanner.scan_repo(ROOT)
    assert count > 0, "no tracked files found: the gate checked nothing"
    bad = scanner.unapproved(findings, STRICT)
    assert not bad, "Leak gate failed:\n" + "\n".join(f" - {f}" for f in bad)
    known = [f for f in findings if f.key in scanner.KNOWN_PRIVATE_LEAKS]
    if known:
        warnings.warn("clean before the public shift: " + "; ".join(map(str, known)), stacklevel=1)


@pytest.mark.parametrize(("rule", "text"), [
    ("google-api-key", "AI" + "za" + X[:35]),
    ("github-token", "gh" + "p_" + X[:36]),
    ("github-token", "gh" + "s_" + X[:36]),
    ("github-pat", "github_" + "pat_" + X),
    ("sk-key", "s" + "k-" + X),
    ("sk-key", "KEY=s" + "k-proj-" + X),
    ("aws-access-key", "AK" + "IA" + "ABCDEFGH12345678"),
    ("private-key", "-----BEGIN " + "PRIVATE KEY-----"),
    ("private-key", "-----BEGIN RSA " + "PRIVATE KEY-----"),
    ("database-url", "postgres" + "://u:p" + AT + "db.internal/x"),
    ("database-url", "postgresql" + "://u:p" + AT + "db.internal/x"),
    ("database-url", "postgresql+psycopg" + "://u:p" + AT + "db.internal/x"),
    ("database-url", "redis" + "://cache.internal:6379"),
    ("database-url", "rediss" + "://default:p" + AT + "cache.internal:6379"),
    ("database-url", "postgresql" + "://localhost" + AT + "db.internal/x"),
    ("email", "mail some.person" + AT + "gmail.com now"),
    ("deployment-host", "https:" + "//my-api.someone.workers" + ".dev/x"),
    ("deployment-host", "https:" + "//my-app.vercel" + ".app"),
    ("deployment-host", "ep-cool-name.eu.neon" + ".tech"),
    ("google-file-id", "https:" + "//docs.google.com/spreadsheets" + "/d/" + DOC_ID + "/edit"),
    ("google-file-id", "https:" + "//drive.google.com/drive" + "/folders/" + DOC_ID[:33]),
    ("google-file-id", "SHEET_ID = '" + DOC_ID + "'"),
    ("google-file-id", "folder " + DOC_ID[:33]),
])
def test_leaks_are_detected(rule, text):
    assert rule in rules(text)


@pytest.mark.parametrize("text", [
    "postgresql" + "://postgres@127.0.0.1:5432/postgres",
    "redis" + "://localhost:6379/0",
    "postgresql" + "://u:p" + AT + "db.example/x",
    "person" + AT + "example.com",
    "git" + AT + "github.com:owner/repo.git",
    "uses: actions/checkout@v4",
    "\\n@pytest.mark.parametrize",
    "task-force-one-hundred disk-usage-report risk-assessment",
    '"integrity": "sha512-' + DOC_ID + '+/abc=="',
    "commit 1" + "a1b2c3d4" * 4,
])
def test_safe_text_is_not_flagged(text):
    assert rules(text) == set()


def test_production_domains_match_with_subdomains_only(monkeypatch):
    monkeypatch.setattr(scanner, "PRODUCTION_DOMAINS", {hashlib.sha256(b"acme-prod.io").hexdigest()})
    for hit in ("acme-prod.io", "https:" + "//api.ACME-prod.io/x", "a" + AT + "b.acme-prod.io"):
        assert "production-domain" in rules(hit), hit
    for miss in ("notacme-prod.io", "acme-prod.io.example", "acme-prod"):
        assert "production-domain" not in rules(miss), miss


@pytest.mark.parametrize("path", [
    "CLAUDE.local.md", "rulebooks/a.md", "docs/lessons/a.md", "memory/a.md", ".env", "apps/x/.env", ".env.production",
    "a.pem", "certs/a.KEY", "data/x.sqlite", "exports/leads.csv",
])
def test_private_artifacts_are_detected(path):
    assert [f.rule for f in scanner.scan_path(path)] == ["private-artifact"]


@pytest.mark.parametrize("path", ["CLAUDE.md", ".env.example", "core_os/memory_guard.py", "docs/monkey.md"])
def test_ordinary_paths_are_not_flagged(path):
    assert scanner.scan_path(path) == []


def test_scan_covers_tracked_files_of_every_kind_and_hides_the_value(tmp_path):
    git = lambda *a: subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)  # noqa: E731
    secret = "gh" + "p_" + X[:36]
    (tmp_path / "with space.txt").write_text(f"ok\n{secret}\n")
    (tmp_path / "utf16.txt").write_bytes(secret.encode("utf-16"))
    (tmp_path / "blob.bin").write_bytes(b"\xff\x00\xfe " + secret.encode() + b"\x00")
    (tmp_path / "link").symlink_to(secret)
    (tmp_path / "gone.txt").write_text(secret)
    git("init", "-q")
    git("add", "-A")
    (tmp_path / "gone.txt").unlink()
    (tmp_path / "untracked.txt").write_text(secret)

    count, findings = scanner.scan_repo(tmp_path)
    assert count == 5
    assert {f.path for f in findings} == {"with space.txt", "utf16.txt", "blob.bin", "link", "gone.txt"}
    assert [f.line for f in findings if f.path == "with space.txt"] == [2]
    assert secret not in "\n".join(map(str, findings))


def test_public_repo_carries_no_known_leak():
    assert scanner.KNOWN_PRIVATE_LEAKS == set()


def test_exceptions_are_exact_and_strict_mode_drops_known_leaks(monkeypatch):
    monkeypatch.setattr(scanner, "KNOWN_PRIVATE_LEAKS", {("docs/a.md", "production-domain", "f" * 16)})
    known = scanner.Finding(*(lambda p, r, h: (p, 1, r, h))(*sorted(scanner.KNOWN_PRIVATE_LEAKS)[0]))
    fixture = scanner.Finding(*(lambda p, r, h: (p, 1, r, h))(*sorted(scanner.TEST_FIXTURES)[0]))
    moved = scanner.Finding("other.py", 1, fixture.rule, fixture.fingerprint)
    changed = scanner.Finding(fixture.path, 1, fixture.rule, "0" * 16)
    everything = [known, fixture, moved, changed]
    assert scanner.unapproved(everything, strict=False) == [moved, changed]
    assert scanner.unapproved(everything, strict=True) == [known, moved, changed]
    assert all(path.startswith("tests/") for path, _, _ in scanner.TEST_FIXTURES)


def test_public_ci_template_keeps_its_locks():
    text = (ROOT / "docs/ci-templates/public-ci.yml").read_text(encoding="utf-8")
    assert re.search(r"^permissions:\n  contents: read\n\n", text, re.M)
    assert text.count("permissions:") == 1, "no job may widen the top-level permissions"
    assert "cancel-in-progress: true" in text
    assert "pull_request" + "_target" not in text
    assert "${{ secrets" not in text
    assert 'HYGIENE_PUBLIC_STRICT: "1"' in text
    uses = re.findall(r"uses: (\S+)", text)
    assert uses and all(re.search(r"@[0-9a-f]{40}$", u) for u in uses), "pin every action to a commit"
