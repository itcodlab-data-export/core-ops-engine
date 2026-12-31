"""`reason` in api/models/base.py: no NUL, control or direction-changing character reaches the audit trail.

The API's own packages are not installed for the core test job, so the rule is read from the source and run with
`re`. The pattern uses only syntax that Python and Pydantic's engine read the same way.
"""
from __future__ import annotations

import ast
import re
import unicodedata
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parents[2] / "api" / "models" / "base.py"


def reason_rule() -> dict:
    for node in ast.parse(BASE.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "Reason":
            [call] = [n for n in ast.walk(node.value) if isinstance(n, ast.Call)]
            return {k.arg: ast.literal_eval(k.value) for k in call.keywords}
    raise AssertionError("Reason not found")


def accepts(text: str) -> bool:
    rule = reason_rule()
    text = text.strip() if rule["strip_whitespace"] else text
    return rule["min_length"] <= len(text) <= rule["max_length"] and re.search(rule["pattern"].replace(r"\z", r"\Z"), text) is not None


def test_every_control_character_is_refused():
    bad = [chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Cc"] + list("\u2028\u2029\u202a\u202e\u2066\u2069")
    assert len(bad) == 65 + 6
    assert [hex(ord(c)) for c in bad if accepts(f"abc{c}def")] == []


@pytest.mark.parametrize("text", ["drill", "client ne roka hai, kal dekhenge", "\u0917\u094d\u0930\u093e\u0939\u0915 \u0928\u0947 \u0930\u094b\u0915\u093e",
                                  "caf\u00e9 (50% done) - ok?", "\u0915\u094d\u200d\u0937 joiner", "  padded  "])
def test_ordinary_reasons_still_pass(text):
    assert accepts(text)
