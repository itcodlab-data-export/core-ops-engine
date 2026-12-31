"""Loads the four cross-PR fix specs and tells whether a tree already has each of them."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

FILE = Path(__file__).with_name("fix_manifest.json")


def load() -> list[dict[str, Any]]:
    return json.loads(FILE.read_text(encoding="utf-8"))["fixes"]


def _holds(rule: Mapping[str, Any], files: Mapping[str, str]) -> bool:
    text = files.get(rule["path"])
    if text is None:
        return False  # a missing file proves nothing, also for "lacks"
    if "contains" in rule:
        return rule["contains"] in text
    if "lacks" in rule:
        return rule["lacks"] not in text
    return rule.get("exists") is True


def resolved(entry: Mapping[str, Any], files: Mapping[str, str]) -> bool:
    """True if at least one of the accepted ways to fix it is completely present."""
    return any(group and all(_holds(rule, files) for rule in group) for group in entry["resolved_when"])
