"""Split a migration file into statements, respecting -- comments, 'strings' and $tag$ bodies.

Used to place an injected failure point after every single statement of a migration.
"""
from __future__ import annotations

import re

_DOLLAR = re.compile(r"\$[A-Za-z_]*\$")


def split_sql(text: str) -> list[str]:
    out, buf, i, n = [], [], 0, len(text)
    while i < n:
        ch = text[i]
        if text.startswith("--", i):
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
            buf.append("\n")
            continue
        if ch == "'":
            end = i + 1
            while end < n:
                if text[end] == "'" and text[end + 1: end + 2] == "'":
                    end += 2
                    continue
                if text[end] == "'":
                    break
                end += 1
            if end >= n:
                raise ValueError("unterminated string literal")
            buf.append(text[i: end + 1])
            i = end + 1
            continue
        m = _DOLLAR.match(text, i) if ch == "$" else None
        if m:
            tag = m.group(0)
            end = text.find(tag, m.end())
            if end < 0:
                raise ValueError(f"unterminated dollar-quoted body {tag}")
            buf.append(text[i: end + len(tag)])
            i = end + len(tag)
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                out.append(stmt)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return out
