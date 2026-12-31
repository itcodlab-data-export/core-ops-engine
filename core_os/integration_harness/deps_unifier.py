"""Finds every requirements.txt, checks that the version ranges can hold together, and lists the
lines the root file is missing. Reads only; nothing is written."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SKIP = {"node_modules", ".venv", "venv", ".git"}
_LINE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;#]*?)\s*(;[^#]*)?(?:\s#.*)?")
_SPEC = re.compile(r"(==|>=|<=|!=|~=|<|>)\s*([0-9]+(?:\.[0-9]+)*)(\.\*)?")
Version = tuple[int, ...]


@dataclass(frozen=True)
class Requirement:
    name: str
    extras: str
    specs: tuple[tuple[str, str], ...]
    source: str
    text: str


@dataclass
class DepsReport:
    requirements: list[Requirement] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)  # ranges that cannot all hold
    duplicates: list[str] = field(default_factory=list)  # same package, different text
    unreadable: list[str] = field(default_factory=list)  # lines that need a person
    add_to_root: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.conflicts and not self.unreadable


def parse_line(line: str, source: str) -> Requirement | None:
    """None for blank and comment lines. ValueError for anything not understood (-r, URLs, odd specs)."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    m = _LINE.fullmatch(text)
    if m is None or text.startswith("-"):
        raise ValueError(text)
    specs = []
    for part in filter(None, (p.strip() for p in m[3].split(","))):
        s = _SPEC.fullmatch(part)
        if s is None or s[3]:
            raise ValueError(text)
        specs.append((s[1], s[2]))
    name = re.sub(r"[-_.]+", "-", m[1]).lower()
    return Requirement(name, (m[2] or "").replace(" ", ""), tuple(specs), source, re.sub(r"\s+#.*$", "", text))


def _version(text: str) -> Version:
    parts = [int(p) for p in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _expand(specs: list[tuple[str, str]]) -> list[tuple[str, Version]]:
    out = []
    for op, text in specs:
        if op == "~=":  # ~=1.4.2 means >=1.4.2,<1.5
            head = [int(p) for p in text.split(".")][:-1] or [0]
            out += [(">=", _version(text)), ("<", tuple(head[:-1] + [head[-1] + 1]))]
        else:
            out.append((op, _version(text)))
    return out


def _holds(v: Version, op: str, want: Version) -> bool:
    return {"==": v == want, "!=": v != want, ">=": v >= want, "<=": v <= want, "<": v < want, ">": v > want}[op]


def satisfiable(specs: list[tuple[str, str]]) -> bool:
    """Is there any version that meets every spec? It is enough to try each bound and a point just above it."""
    rules = _expand(specs)
    bounds = {v for _, v in rules} | {(0,)}
    candidates = bounds | {v + (0, 1) for v in bounds}
    return any(all(_holds(c, op, want) for op, want in rules) for c in candidates)


def unify(root: Path) -> DepsReport:
    report = DepsReport()
    files = sorted(p for p in root.rglob("requirements.txt") if not SKIP & set(p.relative_to(root).parts))
    for path in files:
        source = path.relative_to(root).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                req = parse_line(line, source)
            except ValueError as exc:
                report.unreadable.append(f"{source}:{number}: {exc}")
                continue
            if req is not None:
                report.requirements.append(req)
    by_name: dict[str, list[Requirement]] = {}
    for req in report.requirements:
        by_name.setdefault(req.name, []).append(req)
    for name, reqs in sorted(by_name.items()):
        where = "; ".join(f"{r.source}: {r.text}" for r in reqs)
        if not satisfiable([s for r in reqs for s in r.specs]):
            report.conflicts.append(f"{name}: {where}")
        elif len(reqs) > 1:
            report.duplicates.append(f"{name}: {where}")
        if all(r.source != "requirements.txt" for r in reqs):
            report.add_to_root += sorted({r.text for r in reqs})
    return report
