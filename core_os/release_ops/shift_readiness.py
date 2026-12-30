"""Master Shift readiness report (read-only).

    python -m core_os.release_ops.shift_readiness [--root DIR] [--format json|text] [--deny-file F]

Checks, all fail-closed:
  handoffs   docs/handoffs/*_report.md exist; each names its branch and a passed count and
             reports no failed / skipped / xfailed tests
  hygiene    no secret, PII (email, phone), internal domain or deny-term pattern in any file
  imports    every core_os module parses and its core_os imports resolve (static, no import)
Verdict READY only when nothing is found; exit code 0 = READY, 1 = BLOCKED. Findings list
rule, path and line only, never the matched text.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Iterable

from .import_health import check_imports
from .patterns import scan_text

READY, BLOCKED = "READY", "BLOCKED"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".wrangler", "dist", "build",
             ".mypy_cache", ".ruff_cache"}
SELF_EXEMPT = {"core_os/release_ops/patterns.py", "tools/check_pr_rules.py"}  # they hold the patterns
GENERATED = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}  # third-party registry metadata
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".lock", ".woff", ".woff2"}
MAX_BYTES = 2_000_000
_PASSED = re.compile(r"\b\d+\s+passed\b", re.I)
_BAD_COUNT = re.compile(r"\b[1-9]\d*\s+(?:failed|skipped|xfailed|errors?)\b", re.I)


def _files(root: Path) -> Iterable[Path]:
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            yield Path(cur) / f


def check_handoffs(root: Path) -> list[dict]:
    reports = sorted((root / "docs" / "handoffs").glob("*_report.md"))
    if not reports:
        return [{"rule": "handoff:none", "path": "docs/handoffs", "line": 0}]
    out = []
    for p in reports:
        rel = p.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8", errors="replace")
        if "branch" not in text.lower() or not _PASSED.search(text):
            out.append({"rule": "handoff:incomplete", "path": rel, "line": 0})
        for n, line in enumerate(text.splitlines(), 1):
            if _BAD_COUNT.search(line):
                out.append({"rule": "handoff:failing_tests", "path": rel, "line": n})
    return out


def check_hygiene(root: Path, deny_terms: Iterable[str] = ()) -> tuple[list[dict], int]:
    terms, out, scanned = list(deny_terms), [], 0
    for p in _files(root):
        rel = p.relative_to(root).as_posix()
        if rel in SELF_EXEMPT or p.name in GENERATED or p.suffix.lower() in BINARY_SUFFIXES or p.is_symlink():
            continue
        if p.stat().st_size > MAX_BYTES:
            out.append({"rule": "hygiene:too_large_to_scan", "path": rel, "line": 0})
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        name = p.name.lower()
        if name == ".env" or (name.startswith(".env.") and name != ".env.example") or p.suffix in {".pem", ".key"}:
            out.append({"rule": "secret:env_or_key_file", "path": rel, "line": 0})
        out.extend({"rule": r, "path": rel, "line": n} for r, n in scan_text(text, p.suffix.lower(), terms))
    return out, scanned


def build_report(root: Path, deny_terms: Iterable[str] = ()) -> dict:
    root = root.resolve()
    try:
        hygiene, scanned = check_hygiene(root, deny_terms)
        imports = [{"rule": r, "path": p, "line": n} for r, p, n in check_imports(root)]
        violations = check_handoffs(root) + hygiene + imports
    except Exception as exc:  # fail closed: a scan that cannot finish is a BLOCK
        violations, scanned = [{"rule": f"scan_error:{type(exc).__name__}", "path": "", "line": 0}], 0
    return {
        "verdict": READY if not violations else BLOCKED,
        "violations": sorted(violations, key=lambda v: (v["path"], v["line"], v["rule"])),
        "stats": {"files_scanned": scanned,
                  "handoff_reports": len(list((root / "docs" / "handoffs").glob("*_report.md")))},
    }


def format_text(report: dict) -> str:
    lines = [f"Master Shift Readiness: {report['verdict']}",
             f"files scanned: {report['stats']['files_scanned']}, "
             f"handoff reports: {report['stats']['handoff_reports']}, violations: {len(report['violations'])}"]
    lines += [f"- {v['rule']} {v['path']}:{v['line']}" for v in report["violations"]]
    return "\n".join(lines)


def _deny_terms(deny_file: str | None, env: dict) -> list[str]:
    terms = [t for t in env.get("SHIFT_DENY_TERMS", "").split(",") if t.strip()]
    if deny_file:
        terms += [t for t in Path(deny_file).read_text(encoding="utf-8").splitlines() if t.strip()]
    return terms


def main(argv: list[str] | None = None, env: dict | None = None) -> int:
    ap = argparse.ArgumentParser(prog="shift_readiness", description="Master Shift readiness report (read-only)")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--format", choices=("json", "text"), default="text")
    ap.add_argument("--deny-file", default=None)
    args = ap.parse_args(argv)
    report = build_report(Path(args.root), _deny_terms(args.deny_file, dict(os.environ if env is None else env)))
    print(json.dumps(report, indent=2, sort_keys=True) if args.format == "json" else format_text(report))
    return 0 if report["verdict"] == READY else 1


if __name__ == "__main__":
    sys.exit(main())
