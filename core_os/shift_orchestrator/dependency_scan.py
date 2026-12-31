"""What each open branch needs: other branches, third-party packages, and module names it takes over."""
from __future__ import annotations

import ast
import re
import sys
from typing import Collection, Iterable, Mapping

MODULE_OF = {"pyyaml": "yaml", "google-api-python-client": "googleapiclient"}  # distribution name -> import name


def _imports(path: str, text: str) -> set[str]:
    """Absolute dotted names a file may import. Relative imports are resolved from its own path."""
    package = path.removesuffix(".py").split("/")[:-1]
    found: set[str] = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            if node.level > len(package) + 1:
                continue
            base = package[:len(package) - node.level + 1] if node.level else []
            module = ".".join([*base, *([node.module] if node.module else [])])
            found |= {module, *(f"{module}.{alias.name}" for alias in node.names)}
    return found


def _candidates(module: str) -> tuple[str, str]:
    path = module.replace(".", "/")
    return f"{path}.py", f"{path}/__init__.py"


def infer_dependencies(sources: Mapping[int, Mapping[str, str]],
                       base_paths: Collection[str] = ()) -> dict[int, set[int]]:
    """{pr: PRs whose new files it imports}. Modules already on main create no dependency.

    Optional (try/except) imports count too: order still matters. A file that does not parse raises SyntaxError.
    """
    owners: dict[str, set[int]] = {}
    for pr, files in sources.items():
        for path in files:
            owners.setdefault(path, set()).add(pr)
    needs: dict[int, set[int]] = {pr: set() for pr in sources}
    for pr, files in sources.items():
        for path, text in files.items():
            for module in _imports(path, text) if path.endswith(".py") else ():
                candidates = _candidates(module)
                if not any(c in files or c in base_paths for c in candidates):
                    needs[pr] |= {owner for c in candidates for owner in owners.get(c, ())}
    return needs


def shadowed_modules(paths: Iterable[str], base_paths: Collection[str]) -> list[str]:
    """Modules `x.py` that a new package `x/` would replace on import. The package must re-export the old names."""
    packages = {p.removesuffix("/__init__.py") for p in paths if p.endswith("/__init__.py")}
    return sorted(f"{p}.py" for p in packages if f"{p}.py" in base_paths)


def undeclared_packages(files: Mapping[str, str], requirements: str, local: Collection[str]) -> list[str]:
    """Third-party imports that requirements.txt does not name. `local` is the repo's own top-level folders."""
    names = {m[0].lower() for line in requirements.splitlines() if (m := re.match(r"[A-Za-z0-9._-]+", line.strip()))}
    declared = {MODULE_OF.get(n, n.replace("-", "_")) for n in names}
    used = {module.split(".")[0] for path, text in files.items() if path.endswith(".py")
            for module in _imports(path, text)}
    return sorted(used - declared - set(local) - set(sys.stdlib_module_names) - {""})
