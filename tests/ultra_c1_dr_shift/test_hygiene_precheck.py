from __future__ import annotations

import io
import sys

import pytest

from core_os.shift_orchestrator import hygiene_precheck as hp

FAKES = {  # built in pieces so this file itself stays clean
    "private key": "-----BEGIN RSA " + "PRIVATE KEY-----", "GitHub token": "ghp_" + "a1" * 18,
    "cloud access key": "AKIA" + "Q" * 16, "API key": "sk-live-" + "a" * 24,
    "database URL with password": "postgresql:" + "//user:longpassword" + "@db.internal/x",
    "hard-coded key value": "BACKUP_MASTER_KEY=" + "Ab1" * 12,
}


@pytest.mark.parametrize("label", list(FAKES))
def test_each_secret_kind_is_found_and_never_repeated(label):
    found = hp.scan_file("a.py", f"ok\nx = '{FAKES[label]}'\n".encode())
    assert (found[0].line, found[0].code, found[0].message) == (2, "SECRET", label)
    assert FAKES[label] not in str(found)


@pytest.mark.parametrize("line", [
    "postgresql" + "://postgres@127.0.0.1:5432/x", "BACKUP_MASTER_KEY: ${{ secrets.BACKUP_MASTER_KEY }}",
    "R2_SECRET_ACCESS_KEY = env['R2_SECRET_ACCESS_KEY']", "mail user@example.com or a@mail.example.test",
    "EAC_SYNC_TOKEN = os.environ[name]", "@pytest.fixture()",
    r"import pytest\n@pytest.mark.x"])
def test_ordinary_code_is_clean(line):
    assert hp.scan_file("a.py", line.encode()) == []


def test_real_address_and_forbidden_names_are_found():
    address = "someone" + "@" + "company.io"
    found = hp.scan_file("a.md", f"{address}\nby John Q Founder\n".encode(), ["john q founder", ""])
    assert [(f.line, f.code) for f in found] == [(1, "EMAIL"), (2, "IDENTITY")]
    assert address not in str(found)


@pytest.mark.parametrize("path", [".env", "x/.env.local", "a/key.pem", "leads.CSV", "credentials-1.json", "x.bundle"])
def test_forbidden_files(path):
    assert hp.scan_file(path, b"")[0].code == "FORBIDDEN_FILE"


def test_example_env_images_and_unreadable_files():
    assert hp.scan_file(".env.example", b"X=") == [] and hp.scan_file("a.png", b"\xff\xfe") == []
    assert hp.scan_file("a.bin", b"\xff\xfe\x00")[0].code == "UNREADABLE"


@pytest.mark.parametrize("pattern,line", [("backups/", 1), ("backups", 1), ("x\n\nback*/", 3)])
def test_unanchored_trap_is_found(pattern, line):
    found, = hp.ignore_traps(pattern, ["core_os/backups/crypto.py"])
    assert (found.line, found.code) == (line, "IGNORE_TRAP") and "core_os/backups/" in found.message


@pytest.mark.parametrize("pattern", ["/backups/", "#backups/", "!backups/", "core_os/backups/", "dist/", ""])
def test_anchored_or_unrelated_patterns_pass(pattern):
    assert hp.ignore_traps(pattern, ["core_os/backups/crypto.py"]) == []


SHA = "a" * 40


@pytest.mark.parametrize("proof,problem", [
    (None, "no test proof"), (hp.TestProof("b" * 40, 5, 0, 0, 0), "another commit"),
    (hp.TestProof(SHA, 0, 0, 0, 0), "not fully green"), (hp.TestProof(SHA, 5, 1, 0, 0), "not fully green"),
    (hp.TestProof(SHA, 5, 0, 1, 0), "not fully green"), (hp.TestProof(SHA, 5, 0, 0, 1), "not fully green")])
def test_weak_proof_is_refused(proof, problem):
    assert problem in hp.proof_problem(SHA, proof)


def test_green_proof_for_the_exact_commit_passes():
    assert hp.proof_problem(SHA, hp.TestProof(SHA, 5, 0, 0, 0)) is None
    assert hp.proof_problem(SHA[:7], hp.TestProof(SHA[:7], 5, 0, 0, 0)) is not None


def test_precheck_is_sorted_and_needs_a_gitignore():
    files = {"b.pem": b"", "a.pem": b""}
    assert [(f.path, f.code) for f in hp.precheck(files)] == [
        (".gitignore", "MISSING"), ("a.pem", "FORBIDDEN_FILE"), ("b.pem", "FORBIDDEN_FILE")]
    assert hp.precheck({".gitignore": b"/backups/\n", "a.py": b"x = 1\n"}) == []


def test_command_line(tmp_path, monkeypatch, capsys):
    def run(names, *terms):
        monkeypatch.setattr(sys, "stdin", type("In", (), {"buffer": io.BytesIO("\0".join(names).encode())}))
        return hp.main(list(terms))
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").write_text("/x/\n")
    (tmp_path / "a.py").write_text("hello Name\n")
    assert run([".gitignore", "a.py"]) == 0
    assert run([".gitignore", "a.py"], "name") == 1
    assert "IDENTITY a.py:1" in capsys.readouterr().out
    assert run([]) == 2
