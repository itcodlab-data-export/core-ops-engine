"""The new packages stay offline, small and free of the names they guard against."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from core_os.public_export_verifier.domains import production_lines
from core_os.public_export_verifier.patch_spec_validator import text_violations

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ("kv_cache_writer", "kv_deploy_guard", "public_export_verifier")
MODULES = sorted(p for name in PACKAGES for p in (ROOT / "core_os" / name).glob("*.py"))
OWN = [p for p in [*MODULES, *(ROOT / "tests/ultra_c3_wave2").glob("*.py"), *(ROOT / "core_os").glob("*/fix_manifest.json"),
                   ROOT / "docs/handoffs/c3_wave2_report.md"] if p.is_file()]
OFFLINE = {"socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp", "subprocess", "asyncio", "ctypes", "importlib"}


@pytest.mark.parametrize("path", MODULES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_module_is_small_and_has_no_way_out(path):
    text = path.read_text(encoding="utf-8")
    assert len(text.splitlines()) < 150
    for node in ast.walk(ast.parse(text)):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        assert not {n.split(".")[0] for n in names} & OFFLINE
        assert not (isinstance(node, ast.Attribute) and node.attr in ("write_text", "write_bytes", "unlink", "system", "remove"))
        assert not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("open", "eval", "exec"))


@pytest.mark.parametrize("path", OWN, ids=lambda p: p.name)
def test_own_files_pass_the_hygiene_rules(path):
    text = path.read_text(encoding="utf-8")
    assert production_lines(text) == []
    assert [(n, v) for n, line in enumerate(text.splitlines(), 1) for v in text_violations(line)] == []
