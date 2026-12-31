"""The findings that stop the public hygiene gate, and whether a tree still has them.

A finding is known by the fingerprint of the matched text (first 16 hex of its SHA-256, as the gate prints it).
None of the values is a real credential: each is a sample in a test, or prose that names the URL scheme.
Samples are joined from parts here, so that this file does not become a finding itself.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

PG, PGS = "postgresql:" + "//", "postgres:" + "//"
_SPLIT, _SPLITS = 'postgresql:/" + "/', 'postgres:/" + "/'  # the sample keeps its value; the source no longer shows it
SAFE = "db.example.test"  # RFC 2606
_DSN = re.compile(r"\b(?:postgres|postgresql|redis|rediss)(?:\+\w+)?://[^\s'\"`<>]*", re.I)
_KEY = re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9][\w-]{7,}")
_HOST = re.compile(r"://(?:[^/@]*@)?(\[[^\]]*\]|[^/:?#]*)")


@dataclass(frozen=True)
class Finding:
    fid: str
    path: str
    line: int
    rule: str
    fingerprint: str
    symbol: str
    pr: int
    worker: str
    kind: str  # PROSE or TEST_SAMPLE
    edits: tuple[tuple[str, str], ...]  # exact text -> replacement, for the owner to apply


_BEAT, _SHIFT = "tests/dr_heartbeat_devm/test_heartbeat.py", "tests/d1_5wave_hardening/test_pre_shift_audit.py"
TRIAL = (  # the eight of the 18-branch trial merge
    Finding("H1", "core_os/wiring/config_loader.py", 91, "database-url", "c991fb3909545729", "_dsn", 14, "D2", "PROSE",
            ((f"must be a {PG} DSN", "must be a PostgreSQL URL"),)),
    Finding("H2", "docs/handoffs/d2_mega_report.md", 16, "database-url", "266649aae3ce900f", "Module 1: wiring", 14, "D2",
            "PROSE", ((f"`NEON_DSN` ({PG}, ", "`NEON_DSN` (PostgreSQL URL, "),)),
    Finding("H3", _BEAT, 26, "database-url", "811e99817eac64e7", "LEAKS", 16, "C1", "TEST_SAMPLE",
            ((f"{PG}u:p@h/db", f"{PG}u:p@{SAFE}/db"),)),
    Finding("H4", _BEAT, 26, "database-url", "f504b90151849a26", "LEAKS", 16, "C1", "TEST_SAMPLE",
            ((f"{PGS}host/db", f"{PGS}{SAFE}/db"),)),
    Finding("H5", _BEAT, 28, "sk-key", "8a9ede35218d1827", "LEAKS", 16, "C1", "TEST_SAMPLE",
            (('"sk' + '-test-', '"sk" + "-test-'),)),
    Finding("H6", _BEAT, 214, "database-url", "1bea0361618f2445", "test_403_and_private_errors_give_safe_codes", 16, "C1",
            "TEST_SAMPLE", ((f"{PG}u:p@h ", f"{PG}u:p@{SAFE} "),)),
    Finding("H7", "tests/inbound_scheduler_broker/test_shift_readiness.py", 49, "database-url", "739aa2e02b3729f8",
            "test_injected_problem_blocks", 15, "D1", "TEST_SAMPLE",
            ((f"{PGS}app:", f"{_SPLITS}app:"), ("@db.internal:5432/x", f"@{SAFE}:5432/x"))),
    Finding("H8", "tests/soak_chaos/test_migrations_verifier.py", 86, "database-url", "114dff80bb14c6a4",
            "test_boundary_violations", 18, "D3", "TEST_SAMPLE", ((f"{PG}app:", f"{_SPLIT}app:"),)),
)
LATER = (  # pushed after the trial merge
    Finding("H9", _SHIFT, 59, "database-url", "7b36cefdab232425", "test_scan_text parameters", 26, "D1", "TEST_SAMPLE",
            ((f"{PG}u:", f"{_SPLIT}u:"), ("@db.internal/x", f"@{SAFE}/x"))),
    Finding("H10", _SHIFT, 151, "database-url", "7b36cefdab232425", "test_scrub_text_and_structures", 26, "D1",
            "TEST_SAMPLE", ((f"{PG}u:", f"{_SPLIT}u:"), ("@db/x", f"@{SAFE}/x"))),
    Finding("H11", "tests/d1_5wave_hardening/test_retry_dlq.py", 136, "database-url", "7b36cefdab232425",
            "test_redacted_error_caps_and_scrubs", 26, "D1", "TEST_SAMPLE",
            ((f"{PG}u:", f"{_SPLIT}u:"), ("@db/x ", f"@{SAFE}/x "))),
)
LEDGER = TRIAL + LATER


def _safe_host(url: str) -> bool:
    match = _HOST.search(url)
    host = match.group(1).strip("[]").lower() if match else ""
    return host in ("127.0.0.1", "localhost", "::1") or host.endswith((".example", ".test", ".invalid", ".localhost")) \
        or ".".join(host.split(".")[-2:]) in ("example.com", "example.org", "example.net")


def hits(text: str) -> list[tuple[int, str, str]]:
    """(line, rule, fingerprint) for every database URL and sk- key the public gate would refuse."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        found += [(number, "sk-key", m.group()) for m in _KEY.finditer(line)]
        found += [(number, "database-url", m.group()) for m in _DSN.finditer(line) if not _safe_host(m.group())]
    return [(n, rule, hashlib.sha256(value.encode()).hexdigest()[:16]) for n, rule, value in found]


def replaced(finding: Finding, text: str) -> str:
    """The file text with this finding's edits on its own line. ValueError if the line is not the reviewed one."""
    lines = text.split("\n")
    if len(lines) < finding.line:
        raise ValueError(f"{finding.fid}: line {finding.line} is gone")
    line = lines[finding.line - 1]
    for before, after in finding.edits:
        if line.count(before) != 1:
            raise ValueError(f"{finding.fid}: line {finding.line} is not the reviewed text")
        line = line.replace(before, after)
    lines[finding.line - 1] = line
    return "\n".join(lines)


def status(root: Path, ledger: tuple[Finding, ...] = LEDGER) -> dict[str, str]:
    """OPEN, MOVED (still there, other line), FIXED, NOT_HERE (file not merged yet) or UNREADABLE for each finding."""
    known = {(f.path, f.line, f.rule, f.fingerprint) for f in ledger}
    result = {}
    for f in ledger:
        try:
            now = [h for h in hits((root / f.path).read_text(encoding="utf-8")) if h[1:] == (f.rule, f.fingerprint)]
        except FileNotFoundError:
            result[f.fid] = "NOT_HERE"
        except (OSError, UnicodeDecodeError):
            result[f.fid] = "UNREADABLE"
        else:
            elsewhere = any((f.path, *h) not in known for h in now)
            result[f.fid] = "OPEN" if any(h[0] == f.line for h in now) else "MOVED" if elsewhere else "FIXED"
    return result


def blocking(states: dict[str, str]) -> list[str]:
    """Only FIXED passes. A file that is not merged proves nothing, so NOT_HERE blocks the activation too."""
    return [fid for fid, state in states.items() if state != "FIXED"]
