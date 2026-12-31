"""Steps and file changes of a shift plan. The same tree always gives the same plan, byte for byte."""
from __future__ import annotations

import difflib
import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

READY, DONE, BLOCKED, NOT_HERE = "READY", "DONE", "BLOCKED", "NOT_HERE"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FileChange:
    """An edit (path = new_path) or a move without an edit (before = after)."""
    path: str
    new_path: str
    before: str
    after: str

    def diff(self) -> str:
        if self.path != self.new_path:
            return (f"diff --git a/{self.path} b/{self.new_path}\nsimilarity index 100%\n"
                    f"rename from {self.path}\nrename to {self.new_path}\n")
        out = [f"diff --git a/{self.path} b/{self.path}\n"]
        for line in difflib.unified_diff(self.before.splitlines(keepends=True), self.after.splitlines(keepends=True),
                                         f"a/{self.path}", f"b/{self.path}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
        return "".join(out)

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "new_path": self.new_path, "before_sha256": sha256(self.before),
                "after_sha256": sha256(self.after), "diff": self.diff()}


@dataclass(frozen=True)
class Step:
    step_id: str
    status: str
    detail: str
    changes: tuple[FileChange, ...] = ()
    problems: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"step": self.step_id, "status": self.status, "detail": self.detail, "problems": list(self.problems),
                "changes": [c.to_dict() for c in self.changes]}


def patch(steps: Iterable[Step]) -> str:
    """Only READY steps. A blocked step never ends up half applied."""
    return "".join(c.diff() for s in steps if s.status == READY for c in s.changes)
