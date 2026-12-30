"""Leak scanner behind test_public_repo_hygiene.py. Standard library only.

Findings never contain the matched text, only a short SHA-256 fingerprint, so CI logs stay clean.
Detection text in this package is split or hashed so the scanner does not flag its own source.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from urllib.parse import urlsplit

# --- secrets -----------------------------------------------------------------------------------------------
_B = r"(?<![A-Za-z0-9])"  # left boundary: "task-..." is not an "sk-" key
SECRETS = {
    "google-api-key": re.compile(_B + r"AIza[\w-]{8,}"),
    "github-token": re.compile(_B + r"gh[pousr]_[A-Za-z0-9]{8,}"),
    "github-pat": re.compile(_B + r"github_pat_[A-Za-z0-9_]{8,}"),
    "sk-key": re.compile(_B + r"sk-[A-Za-z0-9][\w-]{7,}"),
    "aws-access-key": re.compile(_B + r"AKIA[0-9A-Z]{8,}"),
    "private-key": re.compile(r"BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY"),
}
DSN = re.compile(r"\b(?:postgres|postgresql|redis|rediss)(?:\+\w+)?://[^\s'\"`<>]*", re.I)
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")  # RFC 2606: can never be real
RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}

# --- files that never belong in a public repo --------------------------------------------------------------
PRIVATE_DIRS = {"rulebooks", "lessons", "memory"}
PRIVATE_NAMES = {"claude.local.md", ".env", ".dev.vars"}
PRIVATE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db", ".csv", ".xlsx")

# --- identity ----------------------------------------------------------------------------------------------
EMAIL = re.compile(r"(?<![\\\w.%+-])[\w.%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
EMAIL_OK = {"git" + "@github.com", "noreply" + "@anthropic.com", "noreply" + "@github.com"}
HOST = re.compile(r"(?<![\w-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w-])", re.I)
# SHA-256 of the owner's production domains. Add one: sha256 of the lower-case registrable domain.
PRODUCTION_DOMAINS = {
    "5a136adcdb379031453689776e07a24e3ddad6438085c35bb40f039759d7e2a3",
    "e5e46b1dcedba102e065adc5c596512b3a084c02842b3d2c9229e7256d80e7af",
}
# A concrete host on one of these is a live deployment.
DEPLOY_HOST = re.compile(
    r"(?<![\w.-])(?:[a-z0-9-]+\.)+(?:workers\.dev|pages\.dev|vercel\.app|onrender\.com|neon\.tech|upstash\.io)\b", re.I)
GOOGLE_URL = re.compile(
    r"(?:docs|drive|script|sheets)\.google\.com/[^\s'\"`<>)]*?(?:/d/|/folders/|/s/|[?&]id=)([\w-]{20,})")
GOOGLE_ID = re.compile(r"(?<![\w/+=-])1(?:[\w-]{32}|[\w-]{43})(?![\w/+=-])")
INTEGRITY = re.compile(r"\bsha(?:1|256|384|512)-[A-Za-z0-9+/=]+")  # npm lockfile hashes

# --- exceptions: (path, rule, fingerprint). Exact file and exact text only ----------------------------------
# Synthetic values inside tests that prove log redaction works.
TEST_FIXTURES = {
    ("tests/test_core006_secrets.py", "sk-key", "2c672ddaaaa0ac58"),
    ("tests/test_core006_secrets.py", "database-url", "4fbbea0e9415809a"),
}
# Real leaks that existed before this gate, in files owned by other workers. Private CI reports them as a
# warning; HYGIENE_PUBLIC_STRICT=1 (public CI) fails on them. Remove entries as files are cleaned; never add.
KNOWN_PRIVATE_LEAKS: set[tuple[str, str, str]] = set()  # all cleaned at the public shift


@dataclass(frozen=True)
class Finding:
    path: str
    line: int  # 0 = the file itself
    rule: str
    fingerprint: str

    @property
    def key(self) -> tuple[str, str, str]:
        return self.path, self.rule, self.fingerprint

    def __str__(self) -> str:
        return f"{self.path}:{self.line} [{self.rule}] fingerprint={self.fingerprint}"


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _reserved(host: str) -> bool:
    host = host.lower()
    return host.endswith(RESERVED_SUFFIXES) or ".".join(host.split(".")[-2:]) in RESERVED_DOMAINS


def _dsn_is_safe(dsn: str) -> bool:
    try:
        host = urlsplit(dsn).hostname or ""
    except ValueError:
        return False
    return host in LOCAL_HOSTS or _reserved(host)


def _is_production(host: str) -> bool:
    labels = host.lower().split(".")
    return any(hashlib.sha256(".".join(labels[i:]).encode()).hexdigest() in PRODUCTION_DOMAINS
               for i in range(len(labels) - 1))


def _matches(line: str) -> Iterator[tuple[str, str]]:
    for rule, pattern in SECRETS.items():
        for m in pattern.finditer(line):
            yield rule, m.group()
    for m in DSN.finditer(line):
        if not _dsn_is_safe(m.group()):
            yield "database-url", m.group()
    for m in EMAIL.finditer(line):
        if m.group().lower() not in EMAIL_OK and not _reserved(m.group(1)):
            yield "email", m.group()
    for m in HOST.finditer(line):
        if _is_production(m.group()):
            yield "production-domain", m.group().lower()
    for m in DEPLOY_HOST.finditer(line):
        yield "deployment-host", m.group().lower()
    for m in GOOGLE_URL.finditer(line):
        yield "google-file-id", m.group(1)
    for m in GOOGLE_ID.finditer(INTEGRITY.sub("", line)):
        text = m.group()
        if re.search(r"[a-z]", text) and re.search(r"[A-Z]", text) and re.search(r"\d", text[1:]):
            yield "google-file-id", text


def scan_text(path: str, text: str) -> list[Finding]:
    return [Finding(path, n, rule, fingerprint(hit))
            for n, line in enumerate(text.splitlines(), 1) for rule, hit in _matches(line)]


def scan_path(path: str) -> list[Finding]:
    parts = path.lower().split("/")
    name = parts[-1]
    private = (bool(PRIVATE_DIRS & set(parts[:-1])) or name in PRIVATE_NAMES or name.endswith(PRIVATE_SUFFIXES)
               or (name.startswith(".env.") and name != ".env.example"))
    return ([Finding(path, 0, "private-artifact", fingerprint(path))] if private else []) + [
        Finding(path, 0, f.rule, f.fingerprint) for f in scan_text(path, path)]


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, check=True).stdout


def scan_repo(root: Path) -> tuple[int, list[Finding]]:
    """Scan every tracked file, binaries included. Returns (files scanned, findings)."""
    entries = [e for e in _git(root, "ls-files", "-s", "-z").decode("utf-8", "surrogateescape").split("\0") if e]
    findings: list[Finding] = []
    for entry in entries:
        meta, path = entry.split("\t", 1)
        mode, blob, _ = meta.split()
        findings += scan_path(path)
        if mode == "160000":  # submodule: its content cannot be checked here
            findings.append(Finding(path, 0, "submodule", fingerprint(path)))
            continue
        file = root / path
        # Working copy when it is a plain file, else the staged blob (symlink target, deleted file).
        raw = file.read_bytes() if mode != "120000" and file.is_file() else _git(root, "cat-file", "blob", blob)
        findings += scan_text(path, raw.replace(b"\0", b"").decode("utf-8", "replace"))  # NUL strip: UTF-16
    return len(entries), findings


def unapproved(findings: list[Finding], strict: bool) -> list[Finding]:
    allowed = TEST_FIXTURES if strict else TEST_FIXTURES | KNOWN_PRIVATE_LEAKS
    return [f for f in findings if f.key not in allowed]
