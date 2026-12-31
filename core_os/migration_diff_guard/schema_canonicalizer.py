"""Canonical schema snapshots and machine-readable drift verdicts.

canonicalize() turns catalog rows (or raw DDL) into a stable {"kind:name": definition} map with
whitespace, comments and trailing semicolons normalized, so the same schema always hashes the same
across repeated applies. diff() compares an expected snapshot with an actual one:

  NO_DRIFT          identical
  ORPHANED_OBJECTS  objects exist that the expected schema does not have (e.g. left by a failure)
  DRIFT             objects missing or with a different definition
  INVALID_SNAPSHOT  the input itself is unusable (fail closed: never reported as clean)
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Iterable

KINDS = ("table", "column", "constraint", "index", "function", "trigger", "ledger")
_WS = re.compile(r"\s+")
_COMMENT = re.compile(r"--[^\n]*")


def canonical_ddl(text: str) -> str:
    """Normalize one definition: drop -- comments, collapse whitespace, trim trailing ';'."""
    if not isinstance(text, str):
        raise TypeError("definition must be text")
    out = _WS.sub(" ", _COMMENT.sub(" ", text)).strip()
    while out.endswith(";"):
        out = out[:-1].rstrip()
    out = re.sub(r"\(\s+", "(", out)
    return re.sub(r"\s+\)", ")", out)


def canonicalize(rows: Iterable[tuple[str, str, str]]) -> dict[str, str]:
    canon: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, (tuple, list)) or len(row) != 3:
            raise ValueError("catalog row must be (kind, name, definition)")
        kind, name, definition = row
        if kind not in KINDS or not isinstance(name, str) or not name:
            raise ValueError(f"bad catalog row kind={kind!r}")
        key = f"{kind}:{name}"
        value = canonical_ddl(definition)
        if key in canon and canon[key] != value:
            raise ValueError(f"conflicting definitions for {key}")
        canon[key] = value
    return dict(sorted(canon.items()))


def fingerprint(canon: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class DriftVerdict:
    status: str
    expected_fingerprint: str
    actual_fingerprint: str
    missing: tuple[str, ...]
    orphaned: tuple[str, ...]
    changed: tuple[str, ...]

    @property
    def clean(self) -> bool:
        return self.status == "NO_DRIFT"

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def diff(expected: dict[str, str], actual: dict[str, str]) -> DriftVerdict:
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return DriftVerdict("INVALID_SNAPSHOT", "", "", (), (), ())
    exp_fp, act_fp = fingerprint(expected), fingerprint(actual)
    missing = tuple(sorted(set(expected) - set(actual)))
    orphaned = tuple(sorted(set(actual) - set(expected)))
    changed = tuple(sorted(k for k in set(expected) & set(actual) if expected[k] != actual[k]))
    if orphaned:
        status = "ORPHANED_OBJECTS"
    elif missing or changed:
        status = "DRIFT"
    else:
        status = "NO_DRIFT"
    return DriftVerdict(status, exp_fp, act_fp, missing, orphaned, changed)


def diff_rows(expected_rows, actual_rows) -> DriftVerdict:
    """Like diff() but from raw rows; an unusable snapshot is INVALID_SNAPSHOT, never clean."""
    try:
        return diff(canonicalize(expected_rows), canonicalize(actual_rows))
    except (ValueError, TypeError):
        return DriftVerdict("INVALID_SNAPSHOT", "", "", (), (), ())
