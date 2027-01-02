"""AUDIT-1 track 2: migration numbering, 3x re-apply with no drift, and a failing file leaves nothing behind."""
from __future__ import annotations

import re

import psycopg
import pytest

from core_os import db as core_db
from core_os.db import apply_migrations

FINGERPRINT = """
SELECT (SELECT string_agg(table_name || '.' || column_name || ':' || data_type || ':' || is_nullable || ':' ||
                          coalesce(column_default, ''), '|' ORDER BY table_name, column_name)
          FROM information_schema.columns WHERE table_schema = 'public') AS columns,
       (SELECT string_agg(indexdef, '|' ORDER BY indexdef) FROM pg_indexes WHERE schemaname = 'public') AS indexes,
       (SELECT string_agg(conname || ':' || pg_get_constraintdef(oid), '|' ORDER BY conname)
          FROM pg_constraint WHERE connamespace = 'public'::regnamespace) AS constraints,
       (SELECT string_agg(tgname, '|' ORDER BY tgname) FROM pg_trigger WHERE NOT tgisinternal) AS triggers,
       (SELECT string_agg(polname || ':' || polrelid::regclass::text, '|' ORDER BY polname) FROM pg_policy) AS policies,
       (SELECT string_agg(relname || ':' || relrowsecurity || relforcerowsecurity, '|' ORDER BY relname)
          FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r') AS rls,
       (SELECT string_agg(version || ':' || checksum, '|' ORDER BY version) FROM schema_migrations) AS versions
"""


def fingerprint(database):
    with database.session() as conn:
        return conn.execute(FINGERPRINT).fetchone()


def test_numbering_is_sequential_without_collisions():
    names = [p.name for p in core_db.migration_files()]
    numbers = [int(re.match(r"^(\d{3})_[a-z0-9_]+\.sql$", n).group(1)) for n in names]
    assert numbers == list(range(1, len(names) + 1)), names


def test_three_applies_leave_the_schema_identical(empty_db):
    apply_migrations(empty_db)
    first = fingerprint(empty_db)
    for _ in range(2):
        apply_migrations(empty_db)
        assert fingerprint(empty_db) == first  # NO_DRIFT
    with empty_db.session() as conn:
        assert conn.execute("SELECT count(*) AS n FROM schema_migrations").fetchone()["n"] == len(core_db.migration_files())


def test_a_failing_migration_is_atomic(empty_db, tmp_path, monkeypatch):
    for src in core_db.migration_files():
        (tmp_path / src.name).write_text(src.read_text())
    n = len(core_db.migration_files()) + 1
    (tmp_path / f"{n:03d}_audit_broken.sql").write_text(
        "CREATE TABLE IF NOT EXISTS audit_half_done (id int);\nSELECT 1/0;\n")
    monkeypatch.setattr(core_db, "MIGRATIONS_DIR", tmp_path)
    with pytest.raises(psycopg.errors.DivisionByZero):
        apply_migrations(empty_db)
    with empty_db.session() as conn:
        assert conn.execute("SELECT to_regclass('audit_half_done') AS t").fetchone()["t"] is None
        assert conn.execute("SELECT count(*) AS n FROM schema_migrations WHERE version LIKE %s",
                            (f"{n:03d}_%",)).fetchone()["n"] == 0
        assert conn.execute("SELECT count(*) AS n FROM schema_migrations").fetchone()["n"] == n - 1
