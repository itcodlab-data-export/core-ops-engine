"""Strict, safe YAML subset for channel contracts (no dependency, no code execution).

Supported: nested mappings, block lists of scalars, inline lists `[a, b]`, comments, scalars.
Refused: tabs, anchors, aliases, tags, multi-docs, flow mappings, duplicate keys, bad indentation,
files over MAX_BYTES or deeper than MAX_DEPTH.
"""
from __future__ import annotations

import re
from typing import Any

from .errors import YamlLiteError

MAX_BYTES = 64 * 1024
MAX_DEPTH = 6
_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")
_INT = re.compile(r"^-?(0|[1-9][0-9]*)$")
_UNSAFE_START = ("&", "*", "!", "{", "|", ">", "%", "@", "`")


def _strip_comment(raw: str) -> str:
    quote = None
    for i, ch in enumerate(raw):
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or raw[i - 1] in " \t"):
            return raw[:i]
    return raw


def _lines(text: str) -> list[tuple[int, str, int]]:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise YamlLiteError(0, "file too large")
    out = []
    for no, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise YamlLiteError(no, "tab character")
        body = _strip_comment(raw).rstrip()
        if not body.strip():
            continue
        if body.strip() in ("---", "..."):
            raise YamlLiteError(no, "multi-document markers are not supported")
        out.append((len(body) - len(body.lstrip(" ")), body.strip(), no))
    return out


def _scalar(token: str, no: int) -> Any:
    token = token.strip()
    if not token:
        raise YamlLiteError(no, "empty value")
    if token[0] in "'\"":
        if len(token) < 2 or token[-1] != token[0] or token[0] in token[1:-1]:
            raise YamlLiteError(no, "bad quoted string")
        return token[1:-1]
    if token.startswith(_UNSAFE_START):
        raise YamlLiteError(no, "unsupported YAML feature")
    low = token.lower()
    if token.startswith("["):
        return _inline_list(token, no)
    if low in ("true", "false", "null", "~"):
        return {"true": True, "false": False}.get(low)
    if _INT.match(token):
        return int(token)
    if ": " in token or token.endswith(":"):
        raise YamlLiteError(no, "unexpected mapping in value")
    return token


def _inline_list(token: str, no: int) -> list:
    if not token.endswith("]"):
        raise YamlLiteError(no, "unclosed inline list")
    inner = token[1:-1].strip()
    if not inner:
        return []
    parts, buf, quote = [], "", None
    for ch in inner:
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in "[]{}":
            raise YamlLiteError(no, "nested flow collections are not supported")
        elif ch == ",":
            parts, buf = parts + [buf], ""
            continue
        buf += ch
    parts.append(buf)
    return [_scalar(p, no) for p in parts]


def _block(lines: list, i: int, indent: int, depth: int) -> tuple[Any, int]:
    if depth > MAX_DEPTH:
        raise YamlLiteError(lines[i][2], "nested too deep")
    is_list = lines[i][1] == "-" or lines[i][1].startswith("- ")
    return _list(lines, i, indent) if is_list else _map(lines, i, indent, depth)


def _list(lines: list, i: int, indent: int) -> tuple[list, int]:
    out = []
    while i < len(lines) and lines[i][0] == indent:
        _, text, no = lines[i]
        if not (text == "-" or text.startswith("- ")):
            raise YamlLiteError(no, "mixed list and mapping at one level")
        item = text[1:].strip()
        if not item or re.match(r"^[A-Za-z_][\w.\-]*:(\s|$)", item):
            raise YamlLiteError(no, "list items must be scalars")
        out.append(_scalar(item, no))
        i += 1
    if i < len(lines) and lines[i][0] > indent:
        raise YamlLiteError(lines[i][2], "bad indentation")
    return out, i


def _map(lines: list, i: int, indent: int, depth: int) -> tuple[dict, int]:
    out: dict[str, Any] = {}
    while i < len(lines) and lines[i][0] == indent:
        _, text, no = lines[i]
        key, sep, rest = text.partition(":")
        if not sep or not _KEY.match(key) or (rest and not rest.startswith(" ")):
            raise YamlLiteError(no, "expected 'key: value'")
        if key in out:
            raise YamlLiteError(no, f"duplicate key {key}")
        i += 1
        if rest.strip():
            out[key] = _scalar(rest, no)
        elif i < len(lines) and lines[i][0] > indent:
            out[key], i = _block(lines, i, lines[i][0], depth + 1)
        else:
            out[key] = None
    if i < len(lines) and lines[i][0] > indent:
        raise YamlLiteError(lines[i][2], "bad indentation")
    return out, i


def loads(text: str) -> dict:
    """Parse one document; the top level must be a mapping."""
    lines = _lines(text)
    if not lines:
        raise YamlLiteError(0, "empty document")
    if lines[0][0] != 0:
        raise YamlLiteError(lines[0][2], "top level must start at column 0")
    value, i = _block(lines, 0, 0, 1)
    if i != len(lines):
        raise YamlLiteError(lines[i][2], "bad indentation")
    if not isinstance(value, dict):
        raise YamlLiteError(lines[0][2], "top level must be a mapping")
    return value
