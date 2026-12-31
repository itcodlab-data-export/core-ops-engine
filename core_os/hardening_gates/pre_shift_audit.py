"""Pre-Master-Shift audit (read-only).

    python -m core_os.hardening_gates.pre_shift_audit [--root DIR] [--format json|text] [--deny-file F]

  claude_md   CLAUDE.md (and the other root docs) hold no real domain left to sanitize
  hygiene     no secret, email, phone, real domain or deny-term finding in any scanned file
  boundaries  each audited package imports only the stdlib, its allowed core_os modules and its
              own third-party allowlist; no network / process / automation imports
Verdict READY only with zero findings; exit 0 = READY, 1 = BLOCKED. Findings carry check,
rule, path and line only. Deny terms (personal names) come from SHIFT_DENY_TERMS or a file
outside the repository, never from this code.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import sys
from pathlib import Path
from typing import Iterable, Mapping

from .audit_rules import scan_text

READY, BLOCKED = "READY", "BLOCKED"
ROOT_DOCS = ("CLAUDE.md", "README.md", "STATE.md", "ARCHITECTURE.md", "CHANGELOG.md")
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".wrangler", "dist",
                       "build", ".mypy_cache"})
SKIP_FILES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml"})
SELF_EXEMPT = frozenset({"core_os/hardening_gates/audit_rules.py", "core_os/hardening_gates/scrubber.py",
                         "tools/check_pr_rules.py"})
BINARY = frozenset({".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2", ".lock"})
FORBIDDEN_IMPORTS = frozenset({"smtplib", "imaplib", "socket", "ssl", "http", "urllib", "urllib3", "requests",
                               "httpx", "aiohttp", "selenium", "playwright", "subprocess", "importlib", "ctypes"})
BOUNDARIES: Mapping[str, frozenset[str]] = {
    "core_os/spam_linter": frozenset({"core_os.errors", "core_os.spam_linter"}),
    "core_os/hardening_gates": frozenset({"core_os.errors", "core_os.secret_broker", "core_os.spam_linter",
                                          "core_os.hardening_gates"}),
}
THIRD_PARTY: Mapping[str, frozenset[str]] = {"core_os/hardening_gates": frozenset({"cryptography"})}


def _walk(root: Path) -> Iterable[Path]:
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            yield Path(cur) / f


def check_hygiene(root: Path, deny_terms: Iterable[str]) -> tuple[list[dict], int]:
    out, scanned, terms = [], 0, list(deny_terms)
    for p in _walk(root):
        rel = p.relative_to(root).as_posix()
        if rel in SELF_EXEMPT or p.name in SKIP_FILES or p.suffix.lower() in BINARY or p.is_symlink():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        check = "claude_md" if rel in ROOT_DOCS else "hygiene"
        out += [{"check": check, "rule": r, "path": rel, "line": n} for r, n in scan_text(text, p.suffix.lower(), terms)]
    return out, scanned


def _resolve(path: Path, root: Path, node: ast.ImportFrom) -> str:
    if node.level == 0:
        return node.module or ""
    parts = list(path.relative_to(root).with_suffix("").parts)[:-1]
    base = parts[: len(parts) - (node.level - 1)] if node.level - 1 <= len(parts) else []
    return ".".join(base + ([node.module] if node.module else []))


def check_boundaries(root: Path, boundaries: Mapping[str, frozenset[str]] = BOUNDARIES) -> list[dict]:
    stdlib = set(sys.stdlib_module_names)
    out = []
    for pkg, allowed in boundaries.items():
        for path in sorted((root / pkg).rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except SyntaxError:
                out.append({"check": "boundaries", "rule": "syntax_error", "path": rel, "line": 0})
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    base = _resolve(path, root, node)
                    mods = [f"{base}.{a.name}" for a in node.names] if node.module is None else [base]
                else:
                    mods = []
                for mod in mods:
                    top = mod.split(".")[0]
                    if top in FORBIDDEN_IMPORTS:
                        rule = "forbidden_import"
                    elif top == "core_os":
                        rule = None if any(mod == a or mod.startswith(a + ".") for a in allowed) else "cross_boundary"
                    elif top in stdlib or top == "__future__" or top in THIRD_PARTY.get(pkg, frozenset()):
                        rule = None
                    else:
                        rule = "unlisted_dependency"
                    if rule:
                        out.append({"check": "boundaries", "rule": rule, "path": rel, "line": node.lineno})
    return out


def build_report(root: Path, deny_terms: Iterable[str] = ()) -> dict:
    root = root.resolve()
    try:
        hygiene, scanned = check_hygiene(root, deny_terms)
        findings = hygiene + check_boundaries(root)
        if not (root / "CLAUDE.md").is_file():
            findings.append({"check": "claude_md", "rule": "missing", "path": "CLAUDE.md", "line": 0})
    except Exception as exc:  # fail closed
        findings, scanned = [{"check": "audit", "rule": f"error:{type(exc).__name__}", "path": "", "line": 0}], 0
    findings.sort(key=lambda f: (f["check"], f["path"], f["line"], f["rule"]))
    claude = [f for f in findings if f["path"] == "CLAUDE.md"]
    return {"verdict": READY if not findings else BLOCKED, "claude_md_ready": not claude,
            "findings": findings, "files_scanned": scanned}


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pre_shift_audit")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--format", choices=("json", "text"), default="text")
    ap.add_argument("--deny-file")
    a = ap.parse_args(argv)
    env = os.environ if env is None else env
    terms = [t for t in env.get("SHIFT_DENY_TERMS", "").split(",") if t.strip()]
    if a.deny_file:
        terms += [t for t in Path(a.deny_file).read_text(encoding="utf-8").splitlines() if t.strip()]
    r = build_report(Path(a.root), terms)
    if a.format == "json":
        print(json.dumps(r, indent=2, sort_keys=True))
    else:
        print(f"Pre-shift audit: {r['verdict']} (CLAUDE.md ready: {r['claude_md_ready']}, "
              f"files: {r['files_scanned']}, findings: {len(r['findings'])})")
        print("\n".join(f"- {f['check']} {f['rule']} {f['path']}:{f['line']}" for f in r["findings"]))
    return 0 if r["verdict"] == READY else 1


if __name__ == "__main__":
    sys.exit(main())
