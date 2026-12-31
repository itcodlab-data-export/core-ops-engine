"""GO / NO_GO scorecard for the public export. GO needs every line to pass; missing evidence is a failure.

    git -C <export> log --all --format=%H%x09%P%x09%ae%x09%ce > log.txt
    python -m core_os.public_export_verifier.export_scorecard <export> log.txt <strict-hygiene-junit.xml> [--markdown]
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from ..kv_cache_writer.patterns import is_reserved
from .domains import production_lines
from .fix_manifest import load, resolved
from .patch_spec_validator import validate_entry
from .snapshot import ExportSnapshot, SnapshotReadError, parse_git_log, parse_junit, read_files

PATCH_TARGETS = ("CLAUDE.md", "core_os/inbound.py", "tests/test_core007_inbound_outbox.py")
RETIRED = "tests/hygiene/"
HYGIENE_V2 = ("tests/hygiene_v2/rules.py", "tests/hygiene_v2/gate.py", "tests/hygiene_v2/test_rules.py")
WORKFLOW = ".github/workflows/ci.yml"
NOREPLY = {"noreply" + "@github.com", "noreply" + "@anthropic.com"}


@dataclass(frozen=True)
class Line:
    code: str
    passed: bool
    detail: str = ""


def _patch_plan(snap: ExportSnapshot) -> list[Line]:
    out = []
    for path in PATCH_TARGETS:
        text = snap.files.get(path)
        lines = [] if text is None else production_lines(text)
        detail = "file missing" if text is None else f"line {lines[0]}" if lines else ""
        out.append(Line(f"DOMAIN_CLEAN:{path}", not detail, detail))
    others = sorted(p for p, t in snap.files.items() if p not in PATCH_TARGETS and production_lines(t))
    out.append(Line("DOMAIN_CLEAN:everything else", not others and bool(snap.files), ", ".join(others[:5])))
    ignore = {x.strip() for x in snap.files.get(".gitignore", "").splitlines()}
    for name in ("backups", "dumps"):
        out.append(Line(f"GITIGNORE_ANCHORED:/{name}/", f"/{name}/" in ignore and f"{name}/" not in ignore))
    return out


def _is_noreply(email: str) -> bool:
    return email in NOREPLY or email.endswith("@users.noreply.github.com") or \
        is_reserved(email.rsplit("@", 1)[-1]) and "@" in email


def _history(snap: ExportSnapshot) -> list[Line]:
    commits = snap.commits or ()
    given = "" if snap.commits is not None else "no git log given"
    foreign = sum(not (_is_noreply(c.author_email) and _is_noreply(c.committer_email)) for c in commits)
    return [
        Line("HISTORY_SINGLE_COMMIT", len(commits) == 1, given or f"{len(commits)} commits"),
        Line("HISTORY_ORPHAN", bool(commits) and not any(c.parents for c in commits), given),
        # The address itself is never printed.
        Line("HISTORY_NOREPLY_ONLY", bool(commits) and not foreign, given or (f"{foreign} commits" if foreign else "")),
    ]


def _hygiene(snap: ExportSnapshot) -> list[Line]:
    old = [p for p in snap.files if p.startswith(RETIRED)]
    missing = [p for p in HYGIENE_V2 if p not in snap.files]
    active = [x for x in snap.files.get(WORKFLOW, "").splitlines() if not x.lstrip().startswith("#")]
    strict = any(re.fullmatch(r"\s*HYGIENE_PUBLIC_STRICT:\s*[\"']1[\"']\s*", x) for x in active)
    runs = any("pytest tests/hygiene_v2" in x for x in active)
    tests, bad = snap.hygiene_run or (0, 0)
    return [
        Line("HYGIENE_V1_RETIRED", not old and bool(snap.files), f"{len(old)} files left" if old else ""),
        Line("HYGIENE_V2_PRESENT", not missing, ", ".join(missing)),
        Line("HYGIENE_STRICT_IN_CI", strict and runs, "" if strict and runs else f"see {WORKFLOW}"),
        Line("HYGIENE_STRICT_RUN", tests > 0 and bad == 0, "no report given" if snap.hygiene_run is None
             else f"{tests} tests, {bad} not passed"),
    ]


def _fixes(snap: ExportSnapshot) -> list[Line]:
    out = []
    for entry in load():
        problems = validate_entry(entry)
        done = not problems and resolved(entry, snap.files)
        out.append(Line(f"CROSS_PR:{entry['id']}", done,
                        "" if done else "invalid spec" if problems else f"open: {entry['cause_at']}"))
    return out


def score(snap: ExportSnapshot) -> list[Line]:
    return _patch_plan(snap) + _history(snap) + _hygiene(snap) + _fixes(snap)


def verdict(lines: list[Line]) -> str:
    return "GO" if lines and all(x.passed for x in lines) else "NO_GO"


def to_json(lines: list[Line]) -> str:
    return json.dumps({"verdict": verdict(lines), "blockers": [x.code for x in lines if not x.passed],
                       "checks": [{"code": x.code, "passed": x.passed, "detail": x.detail} for x in lines]}, indent=2) + "\n"


def to_markdown(lines: list[Line]) -> str:
    rows = [f"| `{x.code}` | {'PASS' if x.passed else 'FAIL'} | {x.detail.replace('|', '/')} |" for x in lines]
    return "\n".join([f"# Public export: {verdict(lines)}", "", "| Check | Result | Detail |", "|---|---|---|", *rows]) + "\n"


def main(argv: list[str]) -> int:
    markdown, args = "--markdown" in argv, [a for a in argv if a != "--markdown"]
    if len(args) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        snap = ExportSnapshot(read_files(Path(args[0])), parse_git_log(Path(args[1]).read_text(encoding="utf-8")),
                              parse_junit(Path(args[2]).read_text(encoding="utf-8")))
    except (SnapshotReadError, OSError) as exc:
        print(f"NO_GO: {exc if isinstance(exc, SnapshotReadError) else type(exc).__name__}", file=sys.stderr)
        return 1
    lines = score(snap)
    print(to_markdown(lines) if markdown else to_json(lines), end="")
    return 0 if verdict(lines) == "GO" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
