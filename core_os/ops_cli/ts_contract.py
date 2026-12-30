"""Reads the dashboard's response contract (apps/dashboard/src/lib/contract.ts) as plain shapes.

That file is a list of constants built from a few helpers: obj, list, record, opt, oneOf, str, num, bool and
literalTrue. Only that small language is understood. Anything else is an error, never skipped.

A shape is "string", "number", "boolean", "true", or a dict with one key: object, list, map, enum or optional.
"""
from __future__ import annotations

import re
from typing import Any

from .wire import CliError

Shape = Any
SCALARS = {"str": "string", "num": "number", "bool": "boolean", "literalTrue": "true"}
_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_CONST = re.compile(r"^(?:export )?const (\w+) = ", re.M)
_TOKEN = re.compile(r"\s*(\.\.\.|[A-Za-z_]\w*|\"[^\"\\]*\"|[(){}\[\]:,;])")


class _Reader:
    def __init__(self, text: str, start: int, known: dict[str, Shape]) -> None:
        self.text, self.at, self.known = text, start, known

    def peek(self) -> str:
        m = _TOKEN.match(self.text, self.at)
        if m is None:
            raise CliError("DASHBOARD_CONTRACT_UNREADABLE")
        return m.group(1)

    def take(self, want: str | None = None) -> str:
        m, token = _TOKEN.match(self.text, self.at), self.peek()
        if want is not None and token != want:
            raise CliError("DASHBOARD_CONTRACT_UNREADABLE")
        self.at = m.end()
        return token

    def items(self, close: str) -> list[Any]:
        out: list[Any] = []
        while self.peek() != close:
            if self.peek() == "...":
                self.take()
                out += self.value()
            else:
                out.append(self.value())
            if self.peek() != close:
                self.take(",")
        self.take(close)
        return out

    def fields(self) -> dict[str, Shape]:
        out: dict[str, Shape] = {}
        while self.peek() != "}":
            name = self.take()
            if self.peek() == ":":
                self.take()
                out[name] = self.value()
            else:  # shorthand: { audit }
                out[name] = self._named(name)
            if self.peek() != "}":
                self.take(",")
        self.take("}")
        return out

    def _named(self, name: str) -> Shape:
        if name in SCALARS:
            return SCALARS[name]
        if name not in self.known:
            raise CliError("DASHBOARD_CONTRACT_UNREADABLE")
        return self.known[name]

    def value(self) -> Any:
        token = self.take()
        if token.startswith('"'):
            return token[1:-1]
        if token == "{":
            return self.fields()
        if token == "[":
            return self.items("]")
        if self.peek() != "(":
            return self._named(token)
        self.take("(")
        args = self.items(")")
        if token == "oneOf" and args and all(isinstance(a, str) for a in args):
            return {"enum": sorted(args)}
        kind = {"obj": "object", "list": "list", "record": "map", "opt": "optional"}.get(token)
        if kind is None or len(args) != 1:
            raise CliError("DASHBOARD_CONTRACT_UNREADABLE")
        return {kind: args[0]}


def parse(source: str) -> dict[str, Shape]:
    """Every constant of the file by name."""
    text, known = _COMMENT.sub("", source), {}
    for m in _CONST.finditer(text):
        if text.startswith("(", m.end()):  # a function, such as reasonOk
            continue
        known[m.group(1)] = _Reader(text, m.end(), known).value()
    return known
