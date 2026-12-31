"""Scanner v2: what must be caught, what must not. Samples are assembled at run time, so this file stays clean."""
from __future__ import annotations

import hashlib
import os
import subprocess
import warnings
from pathlib import Path

import pytest

from tests.hygiene_v2 import gate, rules

ROOT = Path(__file__).resolve().parents[2]
STRICT = os.environ.get("HYGIENE_PUBLIC_STRICT") == "1"
X = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9f"
DOC_ID = "1" + X
AT = "@"
PG, RD = "postgresql" + "://", "redis" + "://"
FAKE_DOMAIN = "acme-prod.io"


@pytest.fixture()
def fake_domain(monkeypatch):
    monkeypatch.setattr(rules, "PRODUCTION_DOMAINS", {hashlib.sha256(FAKE_DOMAIN.encode()).hexdigest()})


def found(text: str, path: str = "src/app.py") -> set[str]:
    return {f.rule for f in rules.scan_text(path, text)}


def test_repo_is_clean():
    count, findings = rules.scan_repo(ROOT)
    assert count > 0, "the gate checked nothing"
    bad = gate.blocking(findings, STRICT)
    assert not bad, "Leak gate failed:\n" + "\n".join(f" - {f}" for f in bad)
    if findings:
        warnings.warn("fixed only during the public shift: " + "; ".join(map(str, findings)), stacklevel=1)


LEAKS = [
    ("google-api-key", "AI" + "za" + X[:35]),
    ("google-oauth-secret", "GOC" + "SPX-" + X[:28]),
    ("google-oauth-token", "ya" + "29." + X),
    ("github-token", "gh" + "p_" + X[:36]),
    ("github-token", "gh" + "o_" + X[:36]),
    ("github-pat", "github_" + "pat_" + X),
    ("sk-key", "s" + "k-" + X),
    ("sk-key", "KEY='s" + "k-ant-" + X + "'"),
    ("aws-access-key", "AK" + "IA" + "ABCDEFGH12345678"),
    ("aws-access-key", "AS" + "IA" + "ABCDEFGH12345678"),
    ("slack-token", "xo" + "xb-" + X[:24]),
    ("npm-token", "np" + "m_" + X[:36]),
    ("neon-api-key", "na" + "pi_" + "a1b2c3d4" * 6),
    ("meta-access-token", "EA" + "AB" + X),
    ("telegram-bot-token", "123456789" + ":AA" + X[:33]),
    ("jwt", "ey" + "J" + X[:20] + ".ey" + "J" + X[:20] + "." + X[:30]),
    ("private-key", "-----BEGIN " + "PRIVATE KEY-----"),
    ("private-key", "-----BEGIN OPENSSH " + "PRIVATE KEY-----"),
    ("database-url", PG + "u:p" + AT + "db.internal/x"),
    ("database-url", "postgres" + "://u:p" + AT + "10.0.0.5/x"),
    ("database-url", "postgresql+psycopg" + "://u:p" + AT + "db.internal/x"),
    ("database-url", RD + "cache.internal:6379"),
    ("database-url", "redi" + "ss" + "://default:p" + AT + "cache.internal:6379"),
    ("database-url", PG + "localhost" + AT + "db.internal/x"),
    ("database-url", PG + "u:p" + AT + "127.0.0.1.evil.io/x"),
    ("email", "ask some.person" + AT + "gmail.com now"),
    ("email", "<first.last+tag" + AT + "sub.company.co.in>"),
    ("deployment-host", "https" + "://my-api.someone.workers" + ".dev/x"),
    ("deployment-host", "https" + "://my-app.VERCEL" + ".app"),
    ("deployment-host", "ep-cool-name.eu.neon" + ".tech"),
    ("deployment-host", "calm-fox-1.upstash" + ".io"),
    ("google-file-id", "https" + "://docs.google.com/spreadsheets" + "/d/" + DOC_ID + "/edit"),
    ("google-file-id", "https" + "://drive.google.com/drive" + "/folders/" + DOC_ID[:33]),
    ("google-file-id", "https" + "://drive.google.com/open" + "?id=" + DOC_ID[:33]),
    ("google-file-id", "SHEET_ID = '" + DOC_ID + "'"),
]


@pytest.mark.parametrize(("rule", "text"), LEAKS)
def test_leak_is_caught_in_source_and_in_tests(rule, text):
    assert rule in found(text)
    assert rule in found(text, "tests/test_x.py"), "a test folder is not a free pass"


@pytest.mark.parametrize("text", [
    PG + "postgres" + AT + "127.0.0.1:5432/postgres", RD + "localhost:6379/0", PG + "u:p" + AT + "[::1]:5432/x",
    PG + "u:p" + AT + "db.example/x", "startswith('" + PG + "')", "accepts " + PG + ", or a file", PG + "user:",
    "person" + AT + "example.com", "person" + AT + "mail.example.org", "git" + AT + "github.com:owner/repo.git",
    "uses: actions/checkout@v4", "\\n@pytest.mark.parametrize", "import x from '@cloudflare/workers-types'",
    "task-force-one-hundred disk-usage-report risk-assessment", "npm_config_cache npm_lifecycle_event",
    '"integrity": "sha512-' + DOC_ID + '+/abc=="', "commit 1" + "a1b2c3d4" * 4, "1" + "0" * 32,
    "AKIA is the prefix", "workers.dev is off", "see docs.google.com for help",
])
def test_safe_text_is_not_flagged(text):
    assert found(text) == set()


@pytest.mark.parametrize("text", [
    "s" + "k-test-abcdefghijk", "s" + "k-live-PLAINTEXT-zz91", PG + "u:p" + AT + "h/db",
    "someone" + AT + "gmail.com", "x" + AT + "outlook.com",
])
def test_obvious_fixture_values_pass_in_tests_only(text):
    assert found(text, "tests/a/test_x.py") == set()
    assert found(text, "core_os/x.py") != set()


@pytest.mark.parametrize("text", [
    "s" + "k-latest" + X, "s" + "k-" + X + "contest", "real.name" + AT + "gmail.com", "-----BEGIN " + "PRIVATE KEY-----",
    PG + "u:p" + AT + "db.company.io/x",
])
def test_fixture_exception_is_narrow(text):
    assert found(text, "tests/test_x.py") != set()


@pytest.mark.parametrize(("path", "expected"), [
    ("tests/test_a.py", True), ("apps/x/test/a.ts", True), ("src/a.test.ts", True), ("src/a.spec.tsx", True),
    ("core_os/a.py", False), ("docs/tests.md", False), ("core_os/testing/a.py", False), ("src/latest.ts", False),
])
def test_what_counts_as_a_test_file(path, expected):
    assert rules.is_test_path(path) is expected


@pytest.mark.parametrize("text", [
    FAKE_DOMAIN, FAKE_DOMAIN + "/a10", "https" + "://api.ACME-prod.io/x", "x.y." + FAKE_DOMAIN, "a" + AT + "b." + FAKE_DOMAIN,
    "'" + FAKE_DOMAIN + "'", FAKE_DOMAIN + ".",
])
def test_production_domain_is_caught(fake_domain, text):
    assert "production-domain" in found(text)


@pytest.mark.parametrize("text", ["not" + FAKE_DOMAIN, FAKE_DOMAIN + ".example", "acme-prod", "acme-prod.iox", "acme.io"])
def test_similar_domains_are_not_flagged(fake_domain, text):
    assert "production-domain" not in found(text)


@pytest.mark.parametrize("path", [
    "CLAUDE.local.md", "rulebooks/a.md", "docs/lessons/a.md", "memory/a.md", ".env", "apps/x/.env", ".env.production",
    ".dev.vars", "a.pem", "certs/a.KEY", "a.p12", "data/x.sqlite", "x.db", "exports/leads.csv", "leads.XLSX",
])
def test_private_artifact_is_caught(path):
    assert [f.rule for f in rules.scan_path(path)] == ["private-artifact"]


@pytest.mark.parametrize("path", ["CLAUDE.md", ".env.example", "core_os/memory_guard.py", "docs/monkey.md", "core_os/db.py"])
def test_ordinary_path_passes(path):
    assert rules.scan_path(path) == []


@pytest.mark.parametrize(("pattern", "fix"), [
    ("backups/", "/backups/"), ("dumps/", "/dumps/"), ("  logs/ ", "/logs/"), ("data/", "/data/"),
])
def test_gitignore_trap_is_caught(pattern, fix):
    assert rules.gitignore_traps("# c\n" + pattern) == [(2, pattern.strip(), fix)]


@pytest.mark.parametrize("pattern", [
    "/backups/", "node_modules/", "__pycache__/", "secrets/", "*.egg-info/", "*.csv", "!backups/", "# backups/", "a/b/", "",
])
def test_gitignore_pattern_is_fine(pattern):
    assert rules.gitignore_traps(pattern) == []


def test_nested_gitignore_is_already_scoped():
    assert found("backups/", ".gitignore") == {"gitignore-trap"}
    assert found("out/", "apps/dashboard/.gitignore") == set()


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def test_git_really_hides_the_package_until_the_pattern_is_anchored(tmp_path):
    git(tmp_path, "init", "-q")
    for folder in ("backups", "core_os/backups"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "x.py").write_text("x = 1\n")
    seen = {}
    for pattern in ("backups/", rules.gitignore_traps("backups/")[0][2]):
        (tmp_path / ".gitignore").write_text(pattern + "\n")
        seen[pattern] = git(tmp_path, "ls-files", "-o", "--exclude-standard").split()
    assert seen == {"backups/": [".gitignore"], "/backups/": [".gitignore", "core_os/backups/x.py"]}


def test_every_kind_of_tracked_file_is_read_and_the_value_stays_hidden(tmp_path):
    secret = "gh" + "p_" + X[:36]
    (tmp_path / "with space.txt").write_text(f"ok\n{secret}\n")
    (tmp_path / "utf16.txt").write_bytes(secret.encode("utf-16"))
    (tmp_path / "blob.bin").write_bytes(b"\xff\x00\xfe " + secret.encode() + b"\x00")
    (tmp_path / "link").symlink_to(secret)
    (tmp_path / "gone.txt").write_text(secret)
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    (tmp_path / "gone.txt").unlink()
    (tmp_path / "untracked.txt").write_text(secret)
    count, findings = rules.scan_repo(tmp_path)
    assert count == 5
    assert {f.path for f in findings} == {"with space.txt", "utf16.txt", "blob.bin", "link", "gone.txt"}
    assert secret not in "\n".join(map(str, findings))
    assert rules.scan_repo(tmp_path) == (count, findings), "same input, same output"


def test_spans_are_exact_and_ordered():
    line = "a " + "real.name" + AT + "gmail.com" + " b " + "gh" + "p_" + X[:36]
    hits = rules.hits(line)
    assert [h.rule for h in hits] == ["email", "github-token"]
    assert all(line[h.start:h.end] == h.text for h in hits)


def test_known_list_is_empty_in_the_public_repo():
    assert gate.KNOWN_PRIVATE == frozenset()


def test_known_list_is_exact_and_ignored_in_strict_mode(monkeypatch):
    path, rule, mark = "CLAUDE.md", "production-domain", "5a136adcdb379031"
    monkeypatch.setattr(gate, "KNOWN_PRIVATE", frozenset({(path, rule, mark)}))
    known, moved = rules.Finding(path, 1, rule, mark), rules.Finding("other.py", 1, rule, mark)
    changed = rules.Finding(path, 1, rule, "0" * 16)
    assert gate.blocking([known, moved, changed], strict=False) == [moved, changed]
    assert gate.blocking([known, moved, changed], strict=True) == [known, moved, changed]
