"""Rehearse the whole shift in memory, or print the fixes a checked-out tree still needs.

python -m core_os.shift_rehearsal_v2.rehearse [ROOT] > shift-fixes.patch
Exit 0 = printed (empty if nothing is needed), 1 = a file is in an unexpected state.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping, Sequence

from .fixes import combine
from .model import Change, ShiftError, Tree, apply
from .planner import FIXES, Step

SKIP = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", ".wrangler", "dist", ".next"}
TEXT = (".py", ".md", ".txt")


def rehearse(base: Tree, steps: Sequence[Step], files: Mapping[int, Tree]) -> dict[str, str]:
    """Merge each PR's files into a copy of the base and apply its fixes.

    A PR may replace a file only if it declares that it updates the PR that brought the file.
    """
    tree, owner = dict(base), {}
    for step in steps:
        added = files[step.pr]
        taken = sorted(p for p in added if p in tree and tree[p] != added[p] and owner.get(p) not in step.updates)
        if taken:
            raise ShiftError(f"PR #{step.pr} would replace {taken[0]}")
        tree.update(added)
        owner.update(dict.fromkeys(added, step.pr))
        for name in step.fixes:
            tree = apply(tree, FIXES[name](tree))
    return tree


def remaining(tree: Tree) -> list[Change]:
    """All fixes at once, for a tree where everything is already merged."""
    return combine(tree, FIXES.values())


def read_tree(root: Path) -> dict[str, str]:
    out = {}
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(names):
            path = Path(folder) / name
            if (name == ".gitignore" or name.endswith(TEXT)) and not path.is_symlink():
                out[path.relative_to(root).as_posix()] = path.read_bytes().decode("utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        patch = "".join(c.diff() for c in remaining(read_tree(Path(args[0]) if args else Path.cwd())))
    except (ShiftError, UnicodeDecodeError, SyntaxError) as exc:
        print(f"rehearse: {exc if isinstance(exc, ShiftError) else type(exc).__name__}", file=sys.stderr)
        return 1
    sys.stdout.write(patch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
