"""Merges every open worker branch in a throwaway clone, runs the tests and writes the manifest.

The real repo is never touched: the work happens in a fresh clone of the remote under the temp
folder, and nothing is pushed. Commands go through an injected Runner, because the repo gate
(R12) keeps process launching out of core_os. The real runner is
tests/db_repositories_integration/run_shift_dry_run.py.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Sequence

from .deps_unifier import unify
from .shift_manifest import ShiftManifest

BRANCH = re.compile(r"refs/heads/(feat/[cd][0-9][A-Za-z0-9._-]*)")
LEAK = re.compile(r"- (?P<file>[^\s:]+):(?P<line>\d+) \[(?P<rule>[a-z-]+)\]")
SCHEMA = "core_os/db_repositories/schema"
WIRING = "tests/db_repositories_integration/wiring_check.py"


@dataclass(frozen=True)
class Result:
    code: int
    out: str


class Runner(Protocol):
    def run(self, args: Sequence[str], cwd: Path) -> Result: ...


class ShiftDryRun:
    def __init__(self, runner: Runner, remote: str, workdir: Path, *, protected: Path, python: str,
                 temp_root: Path = Path("/tmp")) -> None:
        self.workdir, repo = workdir.resolve(), protected.resolve()
        if not self.workdir.is_relative_to(temp_root.resolve()) or self.workdir.is_relative_to(repo):
            raise ValueError("the dry run may only work in the temp folder, outside the repo")
        if self.workdir.exists() and any(self.workdir.iterdir()):
            raise ValueError("the dry run needs an empty folder")
        self.runner, self.remote, self.python = runner, remote, python
        self.clone, self.manifest = self.workdir / "shift", ShiftManifest()

    def _git(self, *args: str) -> Result:
        return self.runner.run(("git", *args), self.clone)

    def execute(self) -> ShiftManifest:
        m = self.manifest
        self.workdir.mkdir(parents=True, exist_ok=True)
        if self.runner.run(("git", "clone", "-q", self.remote, str(self.clone)), self.workdir).code != 0:
            m.errors.append("clone failed")
            return m
        m.base = self._git("rev-parse", "--short", "origin/main").out.strip()
        self._git("checkout", "-q", "--detach", "origin/main")
        branches = sorted(set(BRANCH.findall(self._git("ls-remote", "--heads", "origin").out)))
        if not branches:
            m.errors.append("no open worker branches found")
            return m
        self._find_overlaps(branches)
        for branch in branches:
            self._merge(branch)
        deps = unify(self.clone)
        m.root_requirements_to_add = deps.add_to_root
        m.dependency_problems = deps.conflicts + [f"unreadable {u}" for u in deps.unreadable]
        m.shadowed_modules = find_shadowed(self.clone)
        self._test()
        return m

    def _find_overlaps(self, branches: list[str]) -> None:
        owners: dict[str, list[str]] = {}
        for branch in branches:
            for path in self._git("diff", "--name-only", f"origin/main...origin/{branch}").out.splitlines():
                owners.setdefault(path, []).append(branch)
        self.manifest.overlaps = {p: b for p, b in sorted(owners.items()) if len(b) > 1}

    def _merge(self, branch: str) -> None:
        done = self._git("-c", "user.name=dry-run", "-c", "user.email=dry-run@localhost", "merge", "-q", "--no-ff",
                         "--no-edit", f"origin/{branch}")
        if done.code == 0:
            self.manifest.branches[branch] = self._git("rev-parse", "--short", f"origin/{branch}").out.strip()
            return
        files = self._git("diff", "--name-only", "--diff-filter=U").out.split()
        self.manifest.conflicts[branch] = files or ["merge refused"]
        self._git("merge", "--abort")

    def _pytest(self, name: str, *targets: str) -> tuple[dict[str, int], list[ET.Element]]:
        report = self.workdir / f"{name}.xml"
        self.runner.run((self.python, "-m", "pytest", "-q", f"--junitxml={report}", *targets), self.clone)
        try:
            suite = ET.parse(report).getroot()
        except (OSError, ET.ParseError):
            self.manifest.errors.append(f"{name}: no test report")
            return {}, []
        return summarize(suite)

    def _test(self) -> None:
        m = self.manifest
        m.tests, broken = self._pytest("combined")
        still = set()
        if broken:  # --lf: a failure that passes on its own depends on timing or test order
            still = {_name(c) for c in self._pytest("rerun", "--lf")[1]}
        for case in broken:
            problem = next(e for e in case if e.tag in ("failure", "error"))
            test = _name(case)
            if test not in still:
                m.passes_alone.append(test)
            m.failures.append({"test": test, "message": (problem.get("message") or "").splitlines()[0][:200]
                               if problem.get("message") else problem.tag})
            leaks = [hit.groupdict() for hit in LEAK.finditer(problem.text or "")]
            m.leaks += [x for i, x in enumerate(leaks) if x not in m.leaks and x not in leaks[:i]]
        if (self.clone / WIRING).is_file() and (self.clone / "api").is_dir():
            m.wiring, broken = self._pytest("wiring", WIRING)
            m.failures += [{"test": f"wiring::{c.get('name', '')}", "message": "see wiring report"} for c in broken]
        self._test_mounted({f["test"] for f in m.failures})

    def _test_mounted(self, known: set[str]) -> None:
        """Copy the proposed migrations into the clone and run again: does the mount step break anyone?"""
        proposed, target = sorted((self.clone / SCHEMA).glob("*.sql")), self.clone / "migrations"
        if not proposed or not target.is_dir():
            return
        for path in proposed:
            (target / path.name).write_bytes(path.read_bytes())
        self.manifest.tests_after_mount, broken = self._pytest("mounted")
        new = {_name(c) for c in broken} - known
        still = {_name(c) for c in self._pytest("mounted-rerun", "--lf")[1]} if new else set()
        self.manifest.failures_after_mount = sorted(new)
        self.manifest.passes_alone += sorted(new - still)


def _name(case: ET.Element) -> str:
    return f"{case.get('classname', '')}::{case.get('name', '')}".strip(":")


def summarize(suite: ET.Element) -> tuple[dict[str, int], list[ET.Element]]:
    cases = list(suite.iter("testcase"))
    broken = [c for c in cases if c.find("failure") is not None or c.find("error") is not None]
    skipped = sum(c.find("skipped") is not None for c in cases)
    return {"passed": len(cases) - len(broken) - skipped, "failed": len(broken), "skipped": skipped}, broken


def find_shadowed(root: Path) -> list[str]:
    """x.py next to a package x/: Python imports the package and the file is silently ignored."""
    files = (p for p in root.rglob("*.py") if not {"node_modules", ".git"} & set(p.relative_to(root).parts))
    return sorted(p.relative_to(root).as_posix() for p in files if (p.with_suffix("") / "__init__.py").is_file())
