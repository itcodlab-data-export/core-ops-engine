"""Wave 4 scope assertions: the refused modules do not exist, and nothing in the new code
resolves spintax, keeps a spam-word list, rotates opt-out lines or runs a warm-up network."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

import core_os.hardening_gates as gates
import core_os.spam_linter as linter

REPO = Path(linter.__file__).resolve().parents[2]
NEW_PACKAGES = [Path(linter.__file__).parent, Path(gates.__file__).parent]


@pytest.mark.parametrize("folder", ["core_os/warmup_engine_v2", "core_os/warmup_engine", "core_os/spintax_engine"])
def test_refused_folders_do_not_exist(folder):
    assert not (REPO / folder).exists()


def _py_files():
    return [p for pkg in NEW_PACKAGES for p in sorted(pkg.rglob("*.py"))]


@pytest.mark.parametrize("path", _py_files(), ids=lambda p: p.name)
def test_no_refused_names_in_new_code(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = {n.name.lower() for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    names |= {t.id.lower() for n in ast.walk(tree) if isinstance(n, ast.Assign) for t in n.targets
              if isinstance(t, ast.Name)}
    for bad in ("spintax", "spin", "warmup", "warm_up", "trigger_word", "spam_word", "ring", "rotate", "rotation"):
        assert not any(bad in name for name in names), f"{path.name}: {bad}"


def test_no_spam_word_dictionary_anywhere_in_new_code():
    for path in _py_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Set, ast.List, ast.Tuple)) and len(node.elts) >= 30:
                values = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                assert len(values) < 30, f"{path.name}: large word list"


def test_linter_does_not_resolve_spintax():
    from core_os.spam_linter.copy_linter import lint_body

    body = "{Hi|Hello} " + " ".join(["word"] * 45)
    assert "PLACEHOLDER_UNRESOLVED" in {v.code.value for v in lint_body(body, first_email=True)}


def test_engine_list_is_exactly_the_built_engines():
    from core_os.hardening_gates.dlq_and_retry import ENGINES

    assert ENGINES == ("copy_linter", "footer_builder", "pre_shift_audit")


def test_new_modules_stay_under_150_lines():
    for path in _py_files():
        assert len(path.read_text(encoding="utf-8").splitlines()) < 150, path.name
