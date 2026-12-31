"""Checks a proposed fix (unified diff plus declared paths) and can try it on text in memory. Never writes a file."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from ..errors import CoreOSError
from ..kv_cache_writer import patterns as p
from .domains import is_production

_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ENTRY = {"id": str, "owner_pr": int, "other_prs": list, "failing_test": str, "cause_at": str, "root_cause": str,
          "fix": str, "paths": list, "resolved_when": list, "diff": list}
# `token = make_token()` is ordinary code; a quoted value is not. Hosts every checkout names are fine.
_QUOTED = re.compile(r"\b(?:password|passwd|secret|api[_-]?key|token)\W{0,3}\s*[=:]\s*['\"][^'\"\s]{8,}['\"]", re.I)
_PLATFORM = ("github.com",)
LOCKED = {"core_os/safety_guard.py", "core_os/shield.py", "core_os/upe.py", "contracts/safety_lock.json",
          "tools/check_pr_rules.py"}  # a fix may never loosen the safety core from here


class PatchError(CoreOSError):
    """The diff is malformed or does not fit the text."""


@dataclass
class FilePatch:
    path: str
    hunks: list[tuple[int, list[str]]] = field(default_factory=list)  # (first old line, body lines)


def safe_path(path: Any) -> bool:
    if not isinstance(path, str) or not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", path):
        return False
    return not {".", "..", ".git"} & set(path.split("/"))


def parse_diff(lines: Sequence[str]) -> list[FilePatch]:
    out: list[FilePatch] = []
    i = 0
    while i < len(lines):
        if not (lines[i].startswith("--- a/") and i + 1 < len(lines) and lines[i + 1] == "+++ b/" + lines[i][6:]):
            raise PatchError(f"line {i + 1}: only edits of existing files are supported")
        patch = FilePatch(lines[i][6:])
        i += 2
        while i < len(lines) and (m := _HUNK.match(lines[i])):
            old, new = int(m[2] or 1), int(m[4] or 1)
            body: list[str] = []
            i += 1
            while old > 0 or new > 0:
                if i >= len(lines) or lines[i][:1] not in (" ", "+", "-"):
                    raise PatchError(f"line {i + 1}: hunk is shorter than its header says")
                old -= lines[i][0] in " -"
                new -= lines[i][0] in " +"
                body.append(lines[i])
                i += 1
            if old or new:
                raise PatchError(f"line {i}: hunk does not match its header")
            patch.hunks.append((int(m[1]), body))
        if not patch.hunks:
            raise PatchError(f"{patch.path}: no hunk")
        out.append(patch)
    if not out:
        raise PatchError("empty diff")
    return out


def apply_to_text(patch: FilePatch, text: str) -> str:
    """The patched text. Every context and removed line must be exactly where the hunk says."""
    source, out, at = text.splitlines(), [], 0
    for start, body in patch.hunks:
        old = [x[1:] for x in body if x[0] in " -"]
        if start - 1 < at or source[start - 1:start - 1 + len(old)] != old:
            raise PatchError(f"{patch.path}:{start} does not match")
        out += source[at:start - 1] + [x[1:] for x in body if x[0] in " +"]
        at = start - 1 + len(old)
    return "\n".join(out + source[at:]) + ("\n" if text.endswith("\n") else "")


def text_violations(line: str) -> list[str]:
    """Hygiene rules for source text: stricter on secrets than on dotted names, which code is full of."""
    found = [f"SECRET:{name}" for name, pattern in p.SECRETS.items()
             if (_QUOTED if name == "assigned_secret" else pattern).search(line)]
    if p.DSN.search(line):
        found.append("SECRET:dsn")
    if any(not p.is_reserved(m.group(1)) for m in p.EMAIL.finditer(line)):
        found.append("EMAIL")
    hosts = [m.group(1).lower() for m in p.HOST.finditer(line)]
    if any(is_production(h) or (h.rsplit(".", 1)[-1] in p.COMMON_TLDS and not p.is_reserved(h)
                               and not h.endswith(_PLATFORM)) for h in hosts):
        found.append("REAL_DOMAIN")
    return found


def validate_entry(entry: Any) -> list[str]:
    """Every reason to refuse this fix spec. Empty = valid. Reasons never quote the diff."""
    if not isinstance(entry, Mapping) or set(entry) != set(_ENTRY):
        return ["FIELDS"]
    bad = [f"TYPE:{k}" for k, kind in _ENTRY.items() if not isinstance(entry[k], kind) or not entry[k] and k != "other_prs"]
    if bad or not all(isinstance(x, str) for x in entry["diff"]):
        return bad or ["TYPE:diff"]
    out = [f"PATH_UNSAFE:{n}" for n, path in enumerate(entry["paths"]) if not safe_path(path)]
    if out:
        return out
    out += [f"PATH_LOCKED:{path}" for path in entry["paths"] if path in LOCKED or path.startswith(".github/")]
    try:
        patches = parse_diff(entry["diff"])
    except PatchError as exc:
        return [*out, f"DIFF:{exc}" if "supported" in str(exc) else "DIFF:malformed"]
    touched = [patch.path for patch in patches]
    if sorted(touched) != sorted(set(entry["paths"])):
        out.append("PATHS_DIFFER")  # touches an undeclared file, declares an untouched one, or repeats one
    for patch in patches:
        added = [x[1:] for _, body in patch.hunks for x in body if x[0] == "+"]
        removed = [x for _, body in patch.hunks for x in body if x[0] == "-"]
        if not added and not removed:
            out.append(f"NO_CHANGE:{patch.path}")
        out += [f"{rule}:{patch.path}" for line in added for rule in text_violations(line)]
    for key in ("root_cause", "fix"):
        out += [f"{rule}:{key}" for rule in text_violations(entry[key])]
    return out
