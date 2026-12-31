"""Deterministic fingerprint of the public schema (tables, columns, constraints, indexes,
triggers, functions). Two databases with the same fingerprint have the same schema."""
from __future__ import annotations

import hashlib
import json

import psycopg

QUERIES = {
    "columns": """SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default, '') AS dflt
                  FROM information_schema.columns WHERE table_schema = 'public'
                  ORDER BY table_name, ordinal_position""",
    "constraints": """SELECT c.conrelid::regclass::text AS tbl, c.conname, pg_get_constraintdef(c.oid) AS def
                      FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
                      WHERE n.nspname = 'public' ORDER BY 1, 2""",
    "indexes": "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1",
    "triggers": """SELECT t.tgname, pg_get_triggerdef(t.oid) AS def FROM pg_trigger t
                   JOIN pg_class r ON r.oid = t.tgrelid JOIN pg_namespace n ON n.oid = r.relnamespace
                   WHERE NOT t.tgisinternal AND n.nspname = 'public' ORDER BY 1, 2""",
    "functions": """SELECT p.proname, md5(p.prosrc) AS src FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' ORDER BY 1, 2""",
}


def snapshot(conn: psycopg.Connection) -> dict[str, list[list[str]]]:
    snap = {}
    for name, sql in QUERIES.items():
        rows = conn.execute(sql).fetchall()
        snap[name] = [[str(v) for v in (r.values() if isinstance(r, dict) else r)] for r in rows]
    return snap


def digest(snap: dict[str, list[list[str]]]) -> str:
    return hashlib.sha256(json.dumps(snap, sort_keys=True).encode()).hexdigest()


def counts(snap: dict[str, list[list[str]]]) -> dict[str, int]:
    tables = {row[0] for row in snap["columns"]}
    return {"tables": len(tables)} | {k: len(v) for k, v in snap.items() if k != "columns"}
