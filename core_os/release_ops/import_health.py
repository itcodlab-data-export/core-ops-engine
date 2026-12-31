"""Static import health for core_os: every module parses, and every `core_os` import (absolute
or relative) points at a module file and at names that module defines. Nothing is imported or
executed, so the check is read-only and safe on an untrusted tree."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterator

_DYNAMIC_MARKERS = ("globals().update", "def __getattr__")


def _module_file(root: Path, dotted: str) -> Path | None:
    base = root.joinpath(*dotted.split("."))
    for cand in (base.with_suffix(".py"), base / "__init__.py"):
        if cand.is_file():
            return cand
    return base if base.is_dir() else None  # namespace package


def _defined_names(path: Path) -> set[str] | None:
    """Top-level names a module defines, or None when it builds its namespace dynamically."""
    text = path.read_text(encoding="utf-8")
    if any(m in text for m in _DYNAMIC_MARKERS):
        return None
    names: set[str] = set()
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name):
                        names.add(n.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, (ast.If, ast.Try)):
            return None  # conditional definitions: do not guess
    return names


def _dotted(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _resolve_from(node: ast.ImportFrom, path: Path, root: Path) -> str | None:
    if node.level == 0:
        return node.module
    pkg = _dotted(path, root).split(".")
    if path.name != "__init__.py":
        pkg = pkg[:-1]
    if node.level - 1 > len(pkg) - 1:
        return "<beyond top-level package>"
    base = pkg[: len(pkg) - (node.level - 1)]
    return ".".join(base + ([node.module] if node.module else []))


def _optional_lines(tree: ast.AST) -> set[int]:
    """Lines of imports inside `try` whose own `except` names the missing module: absent by design."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try) and any(isinstance(h.type, ast.Name) and h.type.id in
                                             ("ModuleNotFoundError", "ImportError") for h in node.handlers):
            lines |= {n.lineno for n in node.body if isinstance(n, (ast.Import, ast.ImportFrom))}
    return lines


def check_imports(root: Path, package: str = "core_os") -> Iterator[tuple[str, str, int]]:
    """Yield (rule, relative_path, line) for every broken module or import under `package`."""
    pkg_dir = root / package
    for path in sorted(pkg_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            yield "import:syntax_error", rel, 0
            continue
        optional = _optional_lines(tree)
        for node in ast.walk(tree):
            targets: list[tuple[str, list[str]]] = []
            if isinstance(node, ast.Import):
                targets = [(a.name, []) for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mod = _resolve_from(node, path, root)
                targets = [(mod or "", [a.name for a in node.names if a.name != "*"])]
            for mod, names in targets:
                if not (mod == package or mod.startswith(package + ".") or mod.startswith("<")):
                    continue  # third-party / stdlib: not this check's job
                target = None if mod.startswith("<") else _module_file(root, mod)
                if target is None:
                    if node.lineno in optional and not mod.startswith("<"):
                        continue
                    yield "import:missing_module", rel, node.lineno
                    continue
                defined = _defined_names(target) if target.is_file() else set()
                for name in names:
                    if _module_file(root, f"{mod}.{name}") is not None:
                        continue
                    if defined is not None and name not in defined:
                        yield "import:missing_name", rel, node.lineno
