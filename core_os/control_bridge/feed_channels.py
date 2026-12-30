"""Feed 1: are the three YAML files of every channel present and valid?

The folder scan is done here. The contract rules belong to the channel loader (core_os/cluster), which is
plugged in as a validator. Without it a complete channel is UNVERIFIED, never VALID.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Sequence

from .ports import read_port

FILES = ("policy.yaml", "connector.yaml", "onboarding.yaml")
MAX_BYTES = 64 * 1024
MAX_PROBLEMS = 10
NAME = re.compile(r"_?[a-z][a-z0-9_]{1,40}")
KEY_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_.\[\]]{0,80}")
# Validator text -> fixed code. Unknown text becomes CONTRACT_INVALID, so no file content can leak through.
PHRASES = (
    ("missing file", "FILE_MISSING"), ("forbidden capability", "FORBIDDEN_CAPABILITY"), ("unknown key", "UNKNOWN_KEY"),
    ("wrong type", "WRONG_TYPE"), ("missing", "KEY_MISSING"), ("pinned ceiling", "LIMIT_ABOVE_CEILING"),
    ("limits", "LIMITS_INVALID"), ("pipeline", "PIPELINE_INVALID"), ("jurisdiction", "JURISDICTION_UNSUPPORTED"),
    ("directory name", "CHANNEL_NAME_MISMATCH"), ("not allowed", "VALUE_NOT_ALLOWED"), ("line ", "YAML_UNREADABLE"),
)


def problem(file: str, code: str, key: str | None = None) -> dict[str, Any]:
    return {"file": file, "key": key, "code": code}


def _file_problem(path: Path) -> str | None:
    if path.is_symlink():
        return "SYMLINK_REFUSED"
    if not path.is_file():
        return "FILE_MISSING"
    try:
        if path.stat().st_size > MAX_BYTES:
            return "FILE_TOO_LARGE"
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return "NOT_UTF8"
    except OSError:
        return "FILE_UNREADABLE"
    return None if text.strip() else "FILE_EMPTY"


def to_code(text: str) -> dict[str, Any]:
    """'policy.yaml:limits: outside 0..pinned ceiling' -> file, key and a fixed code."""
    file, _, rest = str(text).partition(":")
    key = rest.partition(":")[0].strip()
    code = next((c for phrase, c in PHRASES if phrase in rest), "CONTRACT_INVALID")
    known = file if file in FILES else "channel"
    return problem(known, code, key if KEY_PATH.fullmatch(key) and code not in ("YAML_UNREADABLE", "FILE_MISSING") else None)


def _channel(folder: Path, validator: Callable[[Path], Sequence[str]] | None) -> dict[str, Any]:
    problems = [problem(f, code) for f in FILES if (code := _file_problem(folder / f))]
    name = folder.name if NAME.fullmatch(folder.name) else None
    if name is None:
        problems.append(problem("channel", "CHANNEL_NAME_INVALID"))
    checked = False
    if not problems and validator is not None:
        result = read_port(validator, folder)
        checked = result.connected
        problems = [to_code(p) for p in result.value] if checked else [problem("channel", "VALIDATOR_FAILED")]
    status = "INVALID" if problems else "VALID" if checked else "UNVERIFIED"
    return {"channel": name or "invalid-name", "status": status, "problems": problems[:MAX_PROBLEMS]}


def read(root: Path, validator: Callable[[Path], Sequence[str]] | None) -> dict[str, Any]:
    folders = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
    return {"validator_connected": validator is not None, "required_files": list(FILES),
            "channels": [_channel(p, validator) for p in folders]}
