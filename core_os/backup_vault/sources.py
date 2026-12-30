"""What goes into each stream. A source is a zero-argument callable that returns items.

AMB: database_source(db, MEMORY_TABLES), optionally combined with a memory folder.
BDB: database_source(db). HBC: combined_source({"db": ..., "memory": ..., "system": directory_source(repo)}).
"""
from __future__ import annotations

import os
from fnmatch import fnmatch
from pathlib import Path
from typing import Callable, Iterable, Mapping

from psycopg import sql

from ..db import Database
from .archive import Item
from .crypto import BackupError

Source = Callable[[], Iterable[Item]]
MEMORY_TABLES = ("branch_memories", "dev_memory_events")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", ".wrangler", "secrets"}
SECRET_FILES = (".env", ".env.*", ".dev.vars", "*.pem", "*.key", "*.p12", "credentials*.json", "service-account*.json")

_COLUMNS = """
SELECT c.relname AS tbl, a.attname AS col, format_type(a.atttypid, a.atttypmod) AS typ
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid
WHERE n.nspname = 'public' AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
ORDER BY c.relname, a.attnum
"""
_SEQUENCES = "SELECT sequencename, last_value FROM pg_sequences WHERE schemaname = 'public' ORDER BY sequencename"


def _copy(conn, query: sql.Composable) -> bytes:
    with conn.cursor().copy(sql.SQL("COPY ({}) TO STDOUT").format(query)) as out:
        return b"".join(bytes(chunk) for chunk in out)


def database_source(db: Database, tables: Iterable[str] | None = None) -> Source:
    """Dump tables from one consistent read-only snapshot. A named table that is missing is an error."""
    wanted = None if tables is None else set(tables)

    def dump() -> list[Item]:
        with db.session() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            conn.execute("SET LOCAL timezone = 'UTC'; SET LOCAL datestyle = 'ISO'; SET LOCAL client_encoding = 'UTF8'")
            schema: dict[str, list[tuple[str, str]]] = {}
            for row in conn.execute(_COLUMNS):
                if wanted is None or row["tbl"] in wanted:
                    schema.setdefault(row["tbl"], []).append((row["col"], row["typ"]))
            if wanted is not None and set(schema) != wanted:
                raise BackupError("a requested table does not exist")
            items = []
            for table, columns in schema.items():
                query = sql.SQL("SELECT {} FROM public.{} t ORDER BY t::text").format(
                    sql.SQL(", ").join(sql.Identifier(c) for c, _ in columns), sql.Identifier(table))
                items.append(Item(f"tables/{table}.copy", _copy(conn, query), tuple(columns)))
            if wanted is None and items:
                items.append(Item("sequences.copy", _copy(conn, sql.SQL(_SEQUENCES)),
                                  (("sequencename", "name"), ("last_value", "bigint"))))
            return items
    return dump


def _is_secret(name: str) -> bool:
    return name != ".env.example" and any(fnmatch(name.lower(), pattern) for pattern in SECRET_FILES)


def directory_source(root: Path) -> Source:
    """Every regular file under root, minus secret-like files, caches and symlinks."""
    def read() -> list[Item]:
        if not Path(root).is_dir():
            raise BackupError("source folder does not exist")

        def stop(exc: OSError) -> None:
            raise BackupError("source folder cannot be read") from None

        items = []
        for folder, dirs, files in os.walk(root, onerror=stop):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for path in (Path(folder) / name for name in sorted(files) if not _is_secret(name)):
                if path.is_file() and not path.is_symlink():
                    items.append(Item(path.relative_to(root).as_posix(), path.read_bytes()))
        return items
    return read


def combined_source(parts: Mapping[str, Source]) -> Source:
    """Merge sources under their own prefix. An empty part is an error, not a smaller backup."""
    def merge() -> list[Item]:
        merged = []
        for prefix, source in parts.items():
            items = list(source())
            if not items:
                raise BackupError("one part of the combined backup is empty")
            merged += [Item(f"{prefix}/{i.name}", i.data, i.columns) for i in items]
        return merged
    return merge
