"""A deliberately small YAML reader for channel files: `key: value`, one nested level, lists of plain scalars.

Everything else (anchors, tags, flow maps, tabs, duplicate keys, quotes inside lists, several documents) is an
error. It may refuse an odd file that the channel loader accepts, never the other way round.
"""
from __future__ import annotations

import re
from typing import Any

MAX_BYTES = 64 * 1024
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")
_INT = re.compile(r"-?(?:0|[1-9][0-9]*)")
_PLAIN = re.compile(r"[A-Za-z0-9_./][A-Za-z0-9_./:+\- ]*")


class YamlError(ValueError):
    """Carries a line number only, never the text of the file."""

    def __init__(self, line: int) -> None:
        super().__init__(f"line {line}")
        self.line = line


def _scalar(text: str, line: int) -> Any:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"" and not re.search(r"['\"\\]", text[1:-1]):
        return text[1:-1]
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if _INT.fullmatch(text):
        return int(text)
    if text.lower() == "null" or not _PLAIN.fullmatch(text) or ": " in text or text.endswith(":"):
        raise YamlError(line)
    return text


def _value(text: str, line: int) -> Any:
    if not text.startswith("["):
        return _scalar(text, line)
    if not text.endswith("]"):
        raise YamlError(line)
    inner = text[1:-1].strip()
    if re.search(r"['\"\[\]{}]", inner):
        raise YamlError(line)
    return [_scalar(p, line) for p in inner.split(",")] if inner else []


def _pair(text: str, line: int) -> tuple[str, str]:
    key, sep, rest = text.partition(":")
    if not sep or not _KEY.fullmatch(key) or (rest and not rest.startswith(" ")):
        raise YamlError(line)
    return key, rest.strip()


def _nested(rows: list[tuple[int, str, int]]) -> Any:
    """The indented lines under one key: all list items, or all simple pairs."""
    indent = rows[0][0]
    for depth, _, line in rows:
        if depth != indent:
            raise YamlError(line)
    if rows[0][1].startswith("- "):
        out = []
        for _, text, line in rows:
            if not text.startswith("- "):
                raise YamlError(line)
            out.append(_scalar(text[2:], line))
        return out
    pairs: dict[str, Any] = {}
    for _, text, line in rows:
        key, rest = _pair(text, line)
        if not rest or key in pairs:
            raise YamlError(line)
        pairs[key] = _value(rest, line)
    return pairs


def loads(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise YamlError(0) from None
    if len(raw) > MAX_BYTES or not text.isprintable() and re.search(r"[^\n\r\x20-\x7e\u00a0-\uffff]", text):
        raise YamlError(0)
    rows = []
    for line, full in enumerate(text.splitlines(), 1):
        body = re.sub(r"(?:^|(?<=\s))#.*$", "", full).rstrip()  # a quoted " #" is cut too, and then refused
        if body.strip():
            rows.append((len(body) - len(body.lstrip(" ")), body.strip(), line))
    out: dict[str, Any] = {}
    i = 0
    while i < len(rows):
        depth, body, line = rows[i]
        if depth != 0:
            raise YamlError(line)
        key, rest = _pair(body, line)
        if key in out:
            raise YamlError(line)
        end = i + 1
        while end < len(rows) and rows[end][0] > 0:
            end += 1
        if bool(rest) == (end > i + 1):  # a key has a value or nested lines, never both and never neither
            raise YamlError(line)
        out[key] = _value(rest, line) if rest else _nested(rows[i + 1:end])
        i = end
    if not out:
        raise YamlError(0)
    return out
