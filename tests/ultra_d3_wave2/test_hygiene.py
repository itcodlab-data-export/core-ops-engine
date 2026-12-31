"""Wave 4: public-hygiene scan (C3 style) over every file this wave adds.

Zero secrets, zero personal data, RFC 2606 domains only, no network imports, small modules, and the
repository PR gate (R1-R12) still green.
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_pr_rules  # noqa: E402

PACKAGES = ("core_os/chaos_forensics", "core_os/quota_governor_v2", "core_os/migration_diff_guard")
NEW_FILES = sorted([p for d in (*PACKAGES, "tests/ultra_d3_wave2") for p in (ROOT / d).glob("*.py")]
                   + [ROOT / "docs/handoffs/d3_wave2_report.md"])
CORE_MODULES = [p for p in NEW_FILES if p.parts[-2] in {d.split("/")[1] for d in PACKAGES}]
IDS = [p.relative_to(ROOT).as_posix() for p in NEW_FILES]
EMAIL = re.compile(r"[\w.+-]+@((?:[\w-]+\.)+[A-Za-z]{2,})")
URL = re.compile(r"https?://([\w.-]+)")
PHONE = re.compile(r"(?<![\w.])(?:\+91[\s-]?)?[6-9]\d{9}(?![\w.])")
ALLOWED_HOSTS = ("example.com", "example.test")
# personal identifiers kept out of public files, stored as code points so this file is clean too
BLOCKED_WORDS = ["".join(map(chr, w)) for w in ((102, 97, 105, 122), (107, 104, 97, 110, 57, 51, 55))]


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_report_and_new_files_exist():
    assert (ROOT / "docs/handoffs/d3_wave2_report.md").is_file()
    assert len(CORE_MODULES) >= 9


@pytest.mark.parametrize("path", NEW_FILES, ids=IDS)
def test_no_secret_patterns(path):
    text = _text(path)
    for pat, label in check_pr_rules.SECRET_PATTERNS:
        assert not pat.search(text), label


@pytest.mark.parametrize("path", NEW_FILES, ids=IDS)
def test_only_rfc2606_domains(path):
    text = _text(path)
    hosts = [m.group(1) for m in EMAIL.finditer(text)] + [m.group(1) for m in URL.finditer(text)]
    bad = [h for h in hosts if not h.lower().endswith(ALLOWED_HOSTS) and "github.com" not in h]
    assert bad == []


@pytest.mark.parametrize("path", NEW_FILES, ids=IDS)
def test_no_personal_data(path):
    low = _text(path).lower()
    assert not any(w in low for w in BLOCKED_WORDS)
    assert not PHONE.search(_text(path))


@pytest.mark.parametrize("path", CORE_MODULES, ids=[p.relative_to(ROOT).as_posix() for p in CORE_MODULES])
def test_core_module_is_small_and_offline(path):
    text = _text(path)
    assert len(text.splitlines()) <= 150
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            assert not {n.split(".")[0] for n in names} & check_pr_rules.FORBIDDEN_IMPORTS
        assert not (isinstance(node, ast.Attribute) and node.attr == "send")
    assert not re.search(r"UPDATE\s+mbc_jobs", text)


def test_repository_pr_gate_is_green():
    errors: list[str] = []
    check_pr_rules.check(errors)
    assert errors == []
