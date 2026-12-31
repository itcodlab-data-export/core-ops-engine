"""Sanitization planner for the public-repo shift.

plan(root)            read-only: works out the replacements and never writes to the repo
apply(target, plan)   edits a clean export only; refuses any folder that is, or is inside, a git checkout

    python -m tests.hygiene_v2.manifest plan                 print the manifest
    python -m tests.hygiene_v2.manifest apply <export-dir>   patch a clean export (all files or none)

Lines are matched by SHA-256, so the manifest holds no private value and survives unrelated edits above a line.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from tests.hygiene_v2.rules import gitignore_traps, hits

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_name("patch_manifest.json")
TARGETS = ("CLAUDE.md", "core_os/inbound/return_loop.py", "tests/test_core007_inbound_outbox.py")
GITIGNORE = ".gitignore"
REPLACEMENTS = {"production-domain": "core-ops.example", "email": "owner" + "@example.com"}  # RFC 2606


class ManifestError(Exception):
    pass


def line_sha(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()


def plan_lines(path: str, text: str) -> list[dict]:
    """One entry per line to change. Spans are character offsets in the original line."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if path == GITIGNORE:
            edits = [{"rule": "gitignore-trap", "start": 0, "end": len(line), "replacement": fix}
                     for _, _, fix in gitignore_traps(line)]
        else:
            edits = [{"rule": h.rule, "start": h.start, "end": h.end, "replacement": REPLACEMENTS[h.rule]}
                     for h in hits(line) if h.rule in REPLACEMENTS]
            # A domain inside an email is covered by the email edit.
            edits = [e for e in edits if not any(o is not e and o["start"] <= e["start"] and e["end"] <= o["end"]
                                                 for o in edits)]
        if edits:
            out.append({"line": n, "line_sha256": line_sha(line), "edits": edits})
    return out


def plan(root: Path) -> dict:
    files = {p: plan_lines(p, (root / p).read_text(encoding="utf-8")) for p in (*TARGETS, GITIGNORE)}
    return {"version": 1, "apply_only_to": "a clean export for the public repo; never the private repo",
            "files": {p: lines for p, lines in files.items() if lines}}


def render(manifest: dict) -> str:
    return json.dumps(manifest, indent=2) + "\n"


def patch_text(path: str, text: str, lines: list[dict]) -> str:
    """Apply one file's entries. Raises unless every planned line is found exactly once per entry."""
    rows = text.splitlines(keepends=True)
    bodies = [r.splitlines()[0] if r.splitlines() else "" for r in rows]
    shas = [line_sha(b) for b in bodies]
    wanted = [entry["line_sha256"] for entry in lines]
    for entry in {e["line_sha256"]: e for e in lines}.values():
        sha = entry["line_sha256"]
        if shas.count(sha) != wanted.count(sha):
            raise ManifestError(f"{path}:{entry['line']} changed since the plan: plan again")
        body = new = bodies[shas.index(sha)]
        for edit in sorted(entry["edits"], key=lambda e: e["start"], reverse=True):
            new = new[:edit["start"]] + edit["replacement"] + new[edit["end"]:]
        rows = [new + r[len(body):] if s == sha else r for r, s in zip(rows, shas)]
    return "".join(rows)


def apply(target: Path, manifest: dict) -> list[str]:
    target = target.resolve()
    if any((p / ".git").exists() for p in (target, *target.parents)):
        raise ManifestError("refused: the target is a git checkout; use a clean export")
    if target.is_symlink() or not target.is_dir():
        raise ManifestError("refused: the target is missing or not a folder")
    new: dict[Path, str] = {}
    for path, lines in manifest["files"].items():
        if path not in (*TARGETS, GITIGNORE):
            raise ManifestError(f"refused: {path} is not a planned file")
        file = target / path
        if file.is_symlink() or not file.is_file():
            raise ManifestError(f"refused: {path} is missing or not a plain file")
        new[file] = patch_text(path, file.read_bytes().decode("utf-8"), lines)
    for file, text in new.items():  # only reached when every file matched
        file.write_bytes(text.encode("utf-8"))
    return list(manifest["files"])


def main(argv: list[str]) -> int:
    if argv == ["plan"]:
        sys.stdout.write(render(plan(ROOT)))
        return 0
    if len(argv) == 2 and argv[0] == "apply":
        try:
            done = apply(Path(argv[1]), json.loads(MANIFEST.read_text(encoding="utf-8")))
        except ManifestError as exc:
            print(exc, file=sys.stderr)
            return 1
        print("patched: " + ", ".join(done))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
