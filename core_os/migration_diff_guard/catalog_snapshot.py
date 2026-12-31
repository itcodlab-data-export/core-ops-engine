"""Read-only catalog snapshot of the public schema: (kind, name, definition) rows.

Only SELECTs on pg_catalog / information_schema and the schema_migrations ledger. Nothing is written.
"""
from __future__ import annotations

CATALOG_SQL = """
SELECT 'table' AS kind, c.relname AS name, c.relkind::text AS def
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
UNION ALL
SELECT 'column', table_name || '.' || column_name,
       data_type || ' null=' || is_nullable || ' default=' || coalesce(column_default, '-')
  FROM information_schema.columns WHERE table_schema = 'public'
UNION ALL
SELECT 'constraint', conrelid::regclass::text || '.' || conname, pg_get_constraintdef(oid)
  FROM pg_constraint WHERE connamespace = 'public'::regnamespace
UNION ALL
SELECT 'index', indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'
UNION ALL
SELECT 'function', p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
       pg_get_functiondef(p.oid)
  FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
UNION ALL
SELECT 'trigger', t.tgrelid::regclass::text || '.' || t.tgname, pg_get_triggerdef(t.oid)
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
 WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace
"""

LEDGER_SQL = "SELECT version, checksum FROM schema_migrations"


def snapshot(conn) -> list[tuple[str, str, str]]:
    """Catalog rows plus the migration ledger (version -> checksum) when the ledger exists."""
    rows = conn.execute(CATALOG_SQL).fetchall()
    out = [(_get(r, "kind", 0), _get(r, "name", 1), _get(r, "def", 2)) for r in rows]
    exists = conn.execute("SELECT to_regclass('public.schema_migrations') IS NOT NULL AS ok").fetchone()
    if _get(exists, "ok", 0):
        for r in conn.execute(LEDGER_SQL).fetchall():
            out.append(("ledger", _get(r, "version", 0), _get(r, "checksum", 1)))
    return out


def _get(row, key: str, idx: int):
    return row[key] if isinstance(row, dict) else row[idx]


def snapshot_db(db) -> list[tuple[str, str, str]]:
    with db.session() as conn:
        return snapshot(conn)
