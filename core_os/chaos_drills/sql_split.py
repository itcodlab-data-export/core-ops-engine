"""Split a migration file into statements, aware of comments, quotes and $tag$ bodies.

Also flags statements that would break the "one file = one transaction" rollback
boundary (BEGIN / COMMIT / ROLLBACK / SAVEPOINT / END at statement level).
"""
from __future__ import annotations

import re

_DOLLAR = re.compile(r"\$[A-Za-z_]*\$")
TX_CONTROL = re.compile(r"^(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b", re.IGNORECASE)


def split_statements(sql: str) -> list[str]:
    out: list[str] = []
    buf: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
            buf.append("\n")
            continue
        if sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if ch == "'":
            j = i + 1
            while j < n and not (sql[j] == "'" and not sql.startswith("''", j)):
                j += 2 if sql.startswith("''", j) else 1
            buf.append(sql[i: j + 1])
            i = j + 1
            continue
        m = _DOLLAR.match(sql, i)
        if m:
            end = sql.find(m.group(0), m.end())
            end = n if end < 0 else end + len(m.group(0))
            buf.append(sql[i:end])
            i = end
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


def without_bodies(stmt: str) -> str:
    """The statement with dollar-quoted bodies blanked (so a plpgsql BEGIN is ignored)."""
    out, i = [], 0
    while True:
        m = _DOLLAR.search(stmt, i)
        if not m:
            out.append(stmt[i:])
            return "".join(out)
        end = stmt.find(m.group(0), m.end())
        out.append(stmt[i:m.start()] + "$$ $$")
        if end < 0:
            return "".join(out)
        i = end + len(m.group(0))


def is_tx_control(stmt: str) -> bool:
    return bool(TX_CONTROL.match(without_bodies(stmt).strip()))
