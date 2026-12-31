"""Shared types of the rehearsal."""
from __future__ import annotations

import difflib
from dataclasses import dataclass
from typing import Mapping

from ..errors import CoreOSError

Tree = Mapping[str, str]  # path -> text


class ShiftError(CoreOSError):
    """The shift cannot be planned or patched safely."""


@dataclass(frozen=True)
class PullRequest:
    number: int
    branch: str
    head_sha: str
    paths: tuple[str, ...]
    depends_on: tuple[int, ...] = ()
    updates: tuple[int, ...] = ()  # earlier PRs whose files this one replaces with a newer version


@dataclass(frozen=True)
class Change:
    """One edited file, or one moved file (new_path differs, text unchanged)."""
    path: str
    before: str
    after: str
    new_path: str | None = None

    def diff(self) -> str:
        if self.new_path is not None:
            return (f"diff --git a/{self.path} b/{self.new_path}\nsimilarity index 100%\n"
                    f"rename from {self.path}\nrename to {self.new_path}\n")
        lines = difflib.unified_diff(self.before.splitlines(keepends=True), self.after.splitlines(keepends=True),
                                     f"a/{self.path}", f"b/{self.path}")
        body = "".join(x if x.endswith("\n") else x + "\n\\ No newline at end of file\n" for x in lines)
        return f"diff --git a/{self.path} b/{self.path}\n{body}"


def apply(tree: Tree, changes: list[Change]) -> dict[str, str]:
    """A new tree with every change applied. Refuses if a file is not what the change expects."""
    out = dict(tree)
    for change in changes:
        if out.get(change.path) != change.before:
            raise ShiftError(f"{change.path} is not in the expected state")
        if change.new_path is None:
            out[change.path] = change.after
        elif change.new_path in out:
            raise ShiftError(f"{change.new_path} already exists")
        else:
            out[change.new_path] = out.pop(change.path)
    return out
