"""Hygiene scanner v2: deterministic leak rules. Standard library only, no network, no clock.

Every hit has an exact span, so manifest.py can plan a replacement. Findings print a fingerprint, never the
value. Detection text is split or hashed so this package passes its own scan.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from urllib.parse import urlsplit

# SHA-256 of the owner's production domains (lower-case registrable domain).
PRODUCTION_DOMAINS = frozenset({
    "5a136adcdb379031453689776e07a24e3ddad6438085c35bb40f039759d7e2a3",
    "e5e46b1dcedba102e065adc5c596512b3a084c02842b3d2c9229e7256d80e7af",
})

_B = r"(?<![A-Za-z0-9])"
_TOKENS = {
    "google-api-key": r"AIza[\w-]{8,}",
    "google-oauth-secret": r"GOCSPX-[\w-]{8,}",
    "google-oauth-token": r"ya29\.[\w-]{8,}",
    "github-token": r"gh[pousr]_[A-Za-z0-9]{8,}",
    "github-pat": r"github_pat_[A-Za-z0-9_]{8,}",
    "sk-key": r"sk-[A-Za-z0-9][\w-]{7,}",
    "aws-access-key": r"A[KS]IA[0-9A-Z]{8,}",
    "slack-token": r"xox[abeoprs]-[A-Za-z0-9-]{8,}",
    "npm-token": r"npm_[A-Za-z0-9]{30,}",
    "neon-api-key": r"napi_[a-z0-9]{20,}",
    "meta-access-token": r"EAA[A-Za-z0-9]{40,}",
    "telegram-bot-token": r"\d{8,10}:AA[\w-]{30,}",
    "jwt": r"eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}",
}
TOKENS = {name: re.compile(_B + body) for name, body in _TOKENS.items()}
TOKENS["private-key"] = re.compile(r"BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY")

DSN = re.compile(r"\b(?:postgres|postgresql|redis|rediss)(?:\+\w+)?://[^\s'\"`<>]*", re.I)
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")  # RFC 2606
RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}
EMAIL = re.compile(r"(?<![\\\w.%+-])[\w.%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-])")
EMAIL_OK = {"git" + "@github.com", "noreply" + "@anthropic.com", "noreply" + "@github.com"}
HOST = re.compile(r"(?<![\w-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w-])", re.I)
DEPLOY_HOST = re.compile(
    r"(?<![\w.-])(?:[a-z0-9-]+\.)+(?:workers\.dev|pages\.dev|vercel\.app|onrender\.com|neon\.tech|upstash\.io)\b", re.I)
GOOGLE_URL = re.compile(
    r"(?:docs|drive|script|sheets)\.google\.com/[^\s'\"`<>)]*?(?:/d/|/folders/|/s/|[?&]id=)([\w-]{20,})")
GOOGLE_ID = re.compile(r"(?<![\w/+=-])1(?:[\w-]{32}|[\w-]{43})(?![\w/+=-])")
# Fixture values that may appear in test files: a marker word inside the token, or a placeholder mailbox name.
_FAKE_WORD = re.compile(r"(?:^|[-_])(?:test|fake|dummy|example|plaintext)(?:[-_]|$)", re.I)
_FAKE_LOCAL_PARTS = {"someone", "somebody", "user", "test", "x", "y"}
INTEGRITY = re.compile(r"\bsha(?:1|256|384|512)-[A-Za-z0-9+/=]+")

PRIVATE_DIRS = {"rulebooks", "lessons", "memory"}
PRIVATE_NAMES = {"claude.local.md", ".env", ".dev.vars"}
PRIVATE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db", ".csv", ".xlsx")

# Folder names that are tool output, private or editor state at every depth: a floating pattern is right for them.
ANY_DEPTH_DIRS = {
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv", "htmlcov", "node_modules", ".wrangler",
    "dist", "build", "coverage", ".next", ".idea", ".vscode", "playwright-report", "test-results", "secrets",
}


@dataclass(frozen=True)
class Hit:
    rule: str
    start: int
    end: int
    text: str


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
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def is_reserved(host: str) -> bool:
    host = host.lower()
    return host.endswith(RESERVED_SUFFIXES) or ".".join(host.split(".")[-2:]) in RESERVED_DOMAINS


def is_production(host: str) -> bool:
    labels = host.lower().split(".")
    return any(hashlib.sha256(".".join(labels[i:]).encode()).hexdigest() in PRODUCTION_DOMAINS
               for i in range(len(labels) - 1))


def _dsn_is_safe(dsn: str) -> bool:
    if re.fullmatch(r"[\w+]+://(?:[\w.-]+:)?[^\w\[]*", dsn):
        return True  # a bare scheme, or a literal cut before password and host: nothing to leak
    try:
        host = urlsplit(dsn).hostname or ""
    except ValueError:
        return False
    return host in LOCAL_HOSTS or is_reserved(host)


def is_test_path(path: str) -> bool:
    *dirs, name = path.lower().split("/")
    return bool({"tests", "test", "__tests__"} & set(dirs)) or bool(re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?$", name))


def is_synthetic(hit: Hit) -> bool:
    """Obvious fixture values. Only consulted for files under a test folder."""
    if hit.rule in TOKENS and hit.rule != "private-key":
        return bool(_FAKE_WORD.search(hit.text))
    if hit.rule == "email":
        return hit.text.split("@")[0].lower() in _FAKE_LOCAL_PARTS
    if hit.rule == "database-url":
        try:
            host = urlsplit(hit.text).hostname or ""
        except ValueError:
            return False
        return bool(host) and "." not in host and ":" not in host  # one label: no public DNS name
    return False


def _hits(line: str) -> Iterator[Hit]:
    for rule, pattern in TOKENS.items():
        for m in pattern.finditer(line):
            yield Hit(rule, *m.span(), m.group())
    for m in DSN.finditer(line):
        if not _dsn_is_safe(m.group()):
            yield Hit("database-url", *m.span(), m.group())
    for m in EMAIL.finditer(line):
        if m.group().lower() not in EMAIL_OK and not is_reserved(m.group(1)):
            yield Hit("email", *m.span(), m.group())
    for m in HOST.finditer(line):
        if is_production(m.group()):
            yield Hit("production-domain", *m.span(), m.group())
    for m in DEPLOY_HOST.finditer(line):
        yield Hit("deployment-host", *m.span(), m.group())
    for m in GOOGLE_URL.finditer(line):
        yield Hit("google-file-id", *m.span(1), m.group(1))
    lock_hashes = [m.span() for m in INTEGRITY.finditer(line)]
    for m in GOOGLE_ID.finditer(line):
        text = m.group()
        mixed = re.search(r"[a-z]", text) and re.search(r"[A-Z]", text) and re.search(r"\d", text[1:])
        if mixed and not any(a <= m.start() < b for a, b in lock_hashes):
            yield Hit("google-file-id", *m.span(), text)


def hits(line: str) -> list[Hit]:
    """All hits in one line, in a fixed order, each (rule, span) once."""
    return sorted(set(_hits(line)), key=lambda h: (h.start, h.end, h.rule))


def gitignore_traps(text: str) -> list[tuple[int, str, str]]:
    """Unanchored folder patterns that also hide source folders of the same name: (line, pattern, fix).

    `backups/` matches at every depth, so a package core_os/backups/ is silently left out of `git add`.
    """
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        pattern = raw.strip()
        name = pattern.rstrip("/")
        if re.fullmatch(r"[\w.-]+/", pattern) and name not in ANY_DEPTH_DIRS:
            out.append((n, pattern, "/" + pattern))
    return out


def scan_text(path: str, text: str) -> list[Finding]:
    in_tests = is_test_path(path)
    out = [Finding(path, n, h.rule, fingerprint(h.text.lower() if h.rule == "production-domain" else h.text))
           for n, line in enumerate(text.splitlines(), 1) for h in hits(line)
           if not (in_tests and is_synthetic(h))]
    if path == ".gitignore":  # nested ones are already limited to their own folder
        out += [Finding(path, n, "gitignore-trap", fingerprint(p)) for n, p, _ in gitignore_traps(text)]
    return out


def scan_path(path: str) -> list[Finding]:
    *dirs, name = path.lower().split("/")
    private = (bool(PRIVATE_DIRS & set(dirs)) or name in PRIVATE_NAMES or name.endswith(PRIVATE_SUFFIXES)
               or (name.startswith(".env.") and name != ".env.example"))
    return ([Finding(path, 0, "private-artifact", fingerprint(path))] if private else []) + [
        Finding(path, 0, h.rule, fingerprint(h.text)) for h in hits(path)]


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
        if mode == "160000":
            findings.append(Finding(path, 0, "submodule", fingerprint(path)))
            continue
        file = root / path
        raw = file.read_bytes() if mode != "120000" and file.is_file() else _git(root, "cat-file", "blob", blob)
        findings += scan_text(path, raw.replace(b"\0", b"").decode("utf-8", "replace"))
    return len(entries), findings
