"""Public-repo hygiene gate. Fails CI if any tracked file could leak a secret, a DSN,
personal or business data, or a private-brain artifact.

Business and personal terms are stored only as SHA-256 digests, so this file itself
reveals nothing. Every tracked file is tokenised; single tokens, joined runs of two or
three tokens, and substrings of long tokens are hashed and compared with the block list.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

BLOCKED_TERM_SHA256 = frozenset({
    "c233e3ad9cee4489aeadfb665cf00af027f995d727a9b090537d67670a7441a1",
    "c79751ed6b95c04067841dc9a1956d06de01156b507cf1e9ca5782ab5bc34d13",
    "17f7134158f00b87fceb711b872d2efaed2bebb1399dd3a8fdb030178556edd9",
    "f09f2874701848d9e712949b0996a123405ecc9c19318a29165bc6f1a375b505",
    "113f63ac166c27a287ed631c067db0f28f596afc0e9815c40ddcd4d522469f38",
    "fcc0cfe5c09fc8bf71c4e433e6803c0df792ed778d0b6397c2a2b22ca82962db",
    "3bcd5d7d655c59c5b60ae56bc0ca9ecafde58ac9bda83a61c4f182dc75e9cc72",
    "eab63ffd3fb98f4f58f24abc487445d54a5736a59a4178a1d2398516d4487c06",
    "8e1f0a29eefb469dc429f6ae42e6b814a0a37535e6f477a6d246303593ba58ba",
    "3f54afbf55e1e267306c87340beae88b3da8c6ff4cc6f99837651b75846f1a4f",
    "f0e772ffc8b6e0178ad4375f93d00da1a592c26fa94b21246cd288fabb5ad270",
    "c32f8a0f89ea5711a4eb9f6065bf4da2dd82d1eb8f4db0871fd451da6a5761e1",
    "a63c4c7215319ff99a8f917a48c385720d0ab3fd3c7362affc2085f7a0cca908",
    "08853122481fcb0020ffc85a149c88faddcbb7a0bf1f6af47b72d35cd70e8aa7",
    "68c07b6bf4f591095ad1c43c065a801822a6c9cdd8e1536413df05c9fc573643",
    "35f9f3e57b063399a82a38160b539c9673896dc5dc0eecc6210cd043a9292977",
    "b1cbb876e05fcc97b8c5d917678fabf30b9e9f316e61d7859ba2fb3ae54464e1",
    "f201a52a071f00fff0673a3653b179c752241d7a8334f454ab176c2ce8024213",
    "cd8e30156164fa76393adfc2cdd5e707b15f9e68262e67153ef8d5e9abb7ceb1",
    "25f6d2ebc3b34f81a12688bf41573baa9c4ed476546eb6d9bec22645b306cce5",
    "7c78eea7a591b0c8a4dad680372e35ca12e11cffdac5c69a39700c8014fbcc82",
    "bbcd088d8e007179d9cc819253b5b55af43e169894e5a3fec15d80cb9294576b",
    "b30944f139d57cd92ef7d96ce45fbe881e84ee22f81e6d5adb6d43ed5cdca4c1",
    "eb070bcd558c431247a91806eb17334b18d9bae30a33962857a66349e00ae2b1",
    "c4305d1907e0400ea6e65f9cb7bc06ecfcbe51f1310f43469c90634705653665",
    "e15ff9ca18d52d21d9c315a0dcd60f7e0603baef2156e6e0fba3232209b879a6",
    "c58b3981f47b3f6662fb1c4268ae824f88dafa462ac26bb62588e1bd7bb354cd",
    "d18154494cd4c59bf0564616ae73ad89ab1956da45b5346ca5a2871eeb4e18f7",
})
SUBSTRING_LENGTHS = (6, 8, 9, 10, 11, 12, 13, 14, 17, 18)  # lengths of the long blocked terms, matched inside bigger tokens

SECRET_PATTERNS = {
    "google api key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "github fine-grained token": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    "api secret key": re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    "aws access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "connection url": re.compile(r"(?i)\b(?:postgres|postgresql|redis|rediss|mongodb|mongodb\+srv|mysql|amqp)://"),
    "bearer literal": re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{32,}"),
}
URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*)://([^\s/\"'<>)\]`$?#{]+)")
EMAIL = re.compile(r"(?<![\\A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
PHONE = re.compile(r"(?<![\d.])(?:\+91[\s-]?[6-9]\d{9}|\+\d{1,3}[\s-]\d{3,4}[\s-]\d{3,4}[\s-]\d{3,4})(?![\d.])")
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "registry.npmjs.org", "example.com", "example.org", "example.net"}
# third-party package metadata (registry, funding links) is allowed only inside the npm lockfiles
LOCKFILES = ("apps/eac-worker/package-lock.json", "apps/kv-cache-worker/package-lock.json",
             "apps/dashboard/package-lock.json", "tests/e2e/package-lock.json")
LOCKFILE_HOSTS = {"registry.npmjs.org", "github.com", "opencollective.com", "tidelift.com"}
# Exact file -> host exceptions for fixed public protocol constants (namespace URIs, a provider's own API
# endpoint). Never a deployment, customer or personal host. Each entry must still be used (test below).
PROTOCOL_HOSTS = {
    "apps/dashboard/src/app/icon.svg": {"www.w3.org"},                    # SVG namespace
    "core_os/adapters/media_adapter.py": {"ns.adobe.com"},                # XMP marker the adapter strips
    "core_os/dr_storage/google_auth.py": {"oauth2.googleapis.com", "www.googleapis.com"},  # token URL, scope
    "core_os/dr_storage/drive_slot_rotator.py": {"www.googleapis.com"},   # Drive v3 endpoints
    "tests/dr_heartbeat_devm/support.py": {"s3.amazonaws.com"},           # S3 XML namespace in the fake
}
FILE_HOSTS = {**{lock: LOCKFILE_HOSTS for lock in LOCKFILES}, **PROTOCOL_HOSTS}
ALLOWED_HOST_SUFFIXES = (".example", ".invalid", ".test", ".localhost", ".example.com", ".example.org", ".example.net")
# SSRF test payloads must name private, reserved and local targets. Only non-routable hosts are tolerated,
# and only in these files; a public or real host there still fails.
PAYLOAD_FILES = ("tests/security_chaos/payloads.py", "tests/security_chaos/test_eac_transport_lock.py",
                 "tests/ultra_c4_ops/test_contracts_parity.py", "tests/control_bridge/test_ops_cli.py",
                 "tests/transport_watchdog/test_transport_isolation.py")
LOCAL_SUFFIXES = (".internal", ".local", ".localdomain")

FORBIDDEN_DIRS = {"rulebooks", "lessons", "memory", "secrets", "dumps", "backups", "exports", ".wrangler"}
FORBIDDEN_NAMES = {"claude.local.md", ".env", ".dev.vars", "id_rsa", "id_ed25519"}
FORBIDDEN_SUFFIXES = (".csv", ".tsv", ".xlsx", ".xls", ".sqlite", ".sqlite3", ".db", ".pem", ".key", ".p12", ".pfx",
                      ".bundle", ".dump")
REQUIRED_IGNORES = (".env", ".env.*", "*.pem", "*.key", "*.csv", "*.sqlite", "CLAUDE.local.md", "/rulebooks/",
                    "/lessons/", "/memory/", "node_modules/", ".dev.vars")
MAX_BYTES = 2_000_000


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    files = [f for f in out.decode().split("\0") if f]
    assert files, "no tracked files: run inside the git checkout"
    return files


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def blocked_terms(text: str) -> int:
    toks = re.findall(r"[a-z0-9]+", text.lower())
    hits = 0
    for i, tok in enumerate(toks):
        cands = {tok, tok + "".join(toks[i + 1:i + 2]), tok + "".join(toks[i + 1:i + 3])}
        if len(tok) > min(SUBSTRING_LENGTHS):
            for n in SUBSTRING_LENGTHS:
                cands.update(tok[j:j + n] for j in range(len(tok) - n + 1))
        hits += sum(1 for c in cands if _h(c) in BLOCKED_TERM_SHA256)
    return hits


def _host(raw: str) -> str:
    m = re.match(r"[A-Za-z0-9.-]*", raw.split("@")[-1])
    return m.group(0).lower().rstrip(".") if m else ""


def _host_ok(host: str, extra: frozenset[str] | set[str] = frozenset()) -> bool:
    return host in ALLOWED_HOSTS or host in extra or host.endswith(ALLOWED_HOST_SUFFIXES)


def non_routable(host: str) -> bool:
    """Private, reserved, loopback, link-local, shared or local-only: never a real deployment host."""
    if host and "." not in host or host.endswith(LOCAL_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(socket.inet_aton(host))  # also the short, octal and hex IPv4 forms
    except (OSError, ValueError):
        return False
    return not addr.is_global or addr.is_multicast


def scan_text(rel: str, text: str) -> list[str]:
    problems = [f"{rel}: {label}" for label, pat in SECRET_PATTERNS.items() if pat.search(text)]
    if blocked_terms(text):
        problems.append(f"{rel}: blocked personal or business term")
    extra = FILE_HOSTS.get(rel, set())
    for _scheme, raw in URL.findall(text):
        host = _host(raw)
        if host and not _host_ok(host, extra) and not (rel in PAYLOAD_FILES and non_routable(host)):
            problems.append(f"{rel}: url host not on the public allow-list")
            break
    for domain in EMAIL.findall(text):
        if not _host_ok(domain.lower()):
            problems.append(f"{rel}: email address")
            break
    if PHONE.search(text):
        problems.append(f"{rel}: phone number")
    return problems


def scan_path(rel: str) -> list[str]:
    parts = [p.lower() for p in Path(rel).parts]
    name = parts[-1]
    problems = []
    if set(parts[:-1]) & FORBIDDEN_DIRS:
        problems.append(f"{rel}: private folder")
    if name in FORBIDDEN_NAMES or (name.startswith(".env.") and name != ".env.example"):
        problems.append(f"{rel}: secret or private file")
    if name.endswith(FORBIDDEN_SUFFIXES) or name.startswith(("credentials", "service-account")):
        problems.append(f"{rel}: data or key file")
    return problems


def test_no_private_paths_tracked():
    problems = [p for rel in tracked() for p in scan_path(rel)]
    assert not problems, f"{len(problems)} hygiene problem(s): " + "; ".join(problems)


def test_no_secrets_pii_or_business_terms_in_tracked_files():
    problems = []
    for rel in tracked():
        path = ROOT / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if len(data) > MAX_BYTES:
            problems.append(f"{rel}: file too large for the public repo")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{rel}: binary file")
            continue
        problems += scan_text(rel, text)
    assert not problems, f"{len(problems)} hygiene problem(s): " + "; ".join(problems)


def test_host_exceptions_are_exact_and_still_needed():
    files = set(tracked())
    for rel, hosts in FILE_HOSTS.items():
        assert rel in files, f"stale host exception: {rel} is not tracked"
        if rel not in LOCKFILES:  # lockfiles are generated; their host set is the shared registry list
            found = {_host(raw) for _scheme, raw in URL.findall((ROOT / rel).read_text(encoding="utf-8"))}
            assert hosts <= found, f"unused host exception in {rel}"
        assert not any(h.endswith(("workers.dev", "pages.dev", "vercel.app", "onrender.com")) for h in hosts), rel


def test_gitignore_blocks_private_artifacts():
    lines = set((ROOT / ".gitignore").read_text(encoding="utf-8").split())
    missing = [p for p in REQUIRED_IGNORES if p not in lines]
    assert not missing, f"missing .gitignore entries: {missing}"


def test_ci_is_least_privilege():
    for wf in sorted((ROOT / ".github/workflows").glob("*.yml")):
        text = wf.read_text(encoding="utf-8")
        assert re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", text, re.M), wf.name
        assert "pull_request_target" not in text, wf.name
        assert "cancel-in-progress: true" in text, wf.name
        for ref in re.findall(r"uses:\s*([^\s#]+)", text):
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), f"{wf.name}: unpinned action {ref}"
        assert "secrets." not in text, f"{wf.name}: CI needs no secrets"


# --- the gate catches what it should (synthetic samples, built at run time) ---
def _join(*parts: str) -> str:
    return "".join(parts)


@pytest.mark.parametrize("sample", [
    _join("AI", "za", "S" * 35),
    _join("gh", "p_", "a" * 36),
    _join("github", "_pat_", "b" * 30),
    _join("sk", "-", "c" * 30),
    _join("AK", "IA", "D" * 16),
    _join("-----BEGIN ", "RSA PRIVATE KEY-----"),
    _join("postgres", "ql", "://", "u:p@h/db"),
    _join("postgres", "://h/db"),
    _join("redis", "://h:6379"),
    _join("rediss", "://h:6380"),
    _join("see https", "://", "docs.", "google.com/spreadsheets/d/x"),
    _join("mail ", "someone", "@", "gmail", ".com"),
    _join("call ", "+91 ", "98", "765", "43210"),
])
def test_gate_detects_synthetic_leaks(sample):
    assert scan_text("sample.txt", sample)


def test_hashed_term_matching_works(monkeypatch):
    fake = "zzsyntheticbrandzz"
    mod = sys.modules[__name__]
    monkeypatch.setattr(mod, "BLOCKED_TERM_SHA256", frozenset({_h(fake), _h("zzbrand"), _h("zzsynthetic")}))
    monkeypatch.setattr(mod, "SUBSTRING_LENGTHS", (len(fake),))
    assert blocked_terms("see zzsynthetic zzbrand today")            # single token
    assert blocked_terms("see ZZ-Synthetic Brand-ZZ today")          # joined run of tokens
    assert blocked_terms("prefixzzsyntheticbrandzzsuffix")           # substring of a long token
    assert not blocked_terms("nothing to see here")


def test_block_list_is_populated():
    assert len(BLOCKED_TERM_SHA256) >= 20 and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in BLOCKED_TERM_SHA256)


@pytest.mark.parametrize("rel", ["rulebooks/a.md", "lessons/b.md", "memory/c.md", "CLAUDE.local.md", ".env",
                                 ".env.prod", "data/leads.csv", "x.sqlite", "k.pem", "k.key", "credentials.json"])
def test_gate_detects_private_paths(rel):
    assert scan_path(rel)


@pytest.mark.parametrize("sample", ["http://127.0.0.1:9/x", "https://eac.example.invalid/sync", "https://eac.test${p}",
                                    "import pytest\\n@pytest.mark.x", "https://user:pw@eac.example.invalid",
                                    "dev@example.com", "host=127.0.0.1 port=5432", "risk-free task-runner"])
def test_gate_allows_synthetic_safe_text(sample):
    assert not scan_text("ok.txt", sample)


def test_payload_exceptions_are_tracked_and_narrow():
    files = set(tracked())
    assert all(rel in files for rel in PAYLOAD_FILES), "stale payload exception"
    for host in ("10.0.0.1", "127.1", "0x7f000001", "169.254.169.254", "100.64.0.1", "intranet", "eac.internal"):
        assert non_routable(host), host
    for host in ("8.8.8.8", "93.184.216.34", "api.github.com", "real-company.in"):
        assert not non_routable(host), host
