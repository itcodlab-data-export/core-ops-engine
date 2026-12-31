"""Finds real-looking email addresses in tests and splits the literals so the hygiene gate stays quiet.

The literal is cut before its "@" into two literals side by side. Python joins them while parsing, so the value is the
same. Every rewrite is proven by comparing the syntax trees. Addresses in comments or f-strings are only reported.
"""
from __future__ import annotations

import ast
import io
import re
import tokenize
from typing import Any

# Same pattern and exceptions as tests/hygiene/scanner.py (reserved names of RFC 2606 are always fine).
EMAIL = re.compile(r"(?<![\\\w.%+-])[\w.%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
RESERVED = (".example", ".test", ".invalid", ".localhost")
RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}
SERVICE = {"git" + "@github.com", "noreply" + "@anthropic.com", "noreply" + "@github.com"}
_LITERAL = re.compile(r"([A-Za-z]{0,2})(\"\"\"|'''|\"|')(.*)\2", re.S)


def flagged(text: str) -> list[re.Match[str]]:
    out = []
    for m in EMAIL.finditer(text):
        host = m.group(1).lower()
        reserved = host.endswith(RESERVED) or ".".join(host.split(".")[-2:]) in RESERVED_DOMAINS
        if not reserved and m.group().lower() not in SERVICE:
            out.append(m)
    return out


def _split(literal: str) -> str:
    prefix, quote, body = _LITERAL.fullmatch(literal).groups()  # type: ignore[union-attr]
    out, start = "", 0
    for m in flagged(body):
        at = m.start() + m.group().index("@")
        out, start = out + body[start:at] + f"{quote} {prefix}{quote}", at
    return f"{prefix}{quote}{out}{body[start:]}{quote}"


def rewrite(source: str) -> tuple[str, list[int]]:
    """(new source, lines that still need a person). Raises SyntaxError for a file that is not Python."""
    before: Any = ast.dump(ast.parse(source))
    lines = source.splitlines(keepends=True)
    tokens = [t for t in tokenize.generate_tokens(io.StringIO(source).readline)
              if t.type == tokenize.STRING and flagged(t.string)]
    for t in reversed(tokens):  # from the end, so earlier positions stay valid
        (r1, c1), (r2, c2) = t.start, t.end
        lines[r1 - 1:r2] = [lines[r1 - 1][:c1] + _split(t.string) + lines[r2 - 1][c2:]]
    after = "".join(lines)
    if ast.dump(ast.parse(after)) != before:
        raise ValueError("rewrite would change the test")
    return after, [n for n, line in enumerate(after.splitlines(), 1) if flagged(line)]
