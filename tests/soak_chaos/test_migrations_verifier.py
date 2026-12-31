"""Migration guards against the repo's real migrations/ files (read-only) and synthetic bad
files in a temp dir, plus a real Postgres double-apply cross-check of the parser."""
import psycopg
import pytest

from core_os.db import apply_migrations, migration_files
from core_os.migrations_verifier import double_apply_checker as dac, rollback_boundary_guard as rbg
from core_os.migrations_verifier.sql_split import split_statements


def test_repo_migrations_pass_double_apply_check():
    rep = dac.check_dir()
    assert rep.ok and rep.files == len(migration_files()) >= 2 and rep.passes == 2 and rep.violations == []
    assert rep.statements >= 40


def test_repo_migrations_pass_boundary_guard():
    rep = rbg.check_dir()
    assert rep.ok and rep.versions == list(range(1, len(migration_files()) + 1)) and rep.head >= 2


def test_trigger_definitions_mentioning_delete_are_not_flagged():
    stmt = "CREATE OR REPLACE TRIGGER t_append_only BEFORE UPDATE OR DELETE ON t FOR EACH ROW EXECUTE FUNCTION f()"
    assert dac.classify(stmt) == ("replace", "t_append_only")


def test_splitter_keeps_dollar_bodies_quotes_and_drops_comments():
    sql = ("-- head ; comment\nCREATE OR REPLACE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$\n"
           "BEGIN RAISE EXCEPTION 'no; way'; END; $$;\n/* block ; */ INSERT INTO c (id) VALUES (';') "
           "ON CONFLICT (id) DO NOTHING;\nCOMMENT ON TABLE c IS 'it''s; fine';")
    stmts = split_statements(sql)
    assert len(stmts) == 3
    assert stmts[0].endswith("$$") and "'no; way'" in stmts[0]
    assert [dac.classify(s)[0] for s in stmts] == ["replace", "upsert", "comment"]


@pytest.mark.parametrize("stmt,code", [
    ("CREATE TABLE t (id int)", "NOT_DOUBLE_APPLY_SAFE"),
    ("CREATE UNIQUE INDEX i ON t (id)", "NOT_DOUBLE_APPLY_SAFE"),
    ("CREATE FUNCTION f() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$", "NOT_DOUBLE_APPLY_SAFE"),
    ("INSERT INTO t (id) VALUES (1)", "NOT_DOUBLE_APPLY_SAFE"),
    ("ALTER TABLE t ADD COLUMN c int", "NOT_DOUBLE_APPLY_SAFE"),
    ("UPDATE t SET c = 1", "NOT_DOUBLE_APPLY_SAFE"),
    ("DROP TABLE t", "DESTRUCTIVE"), ("DROP TABLE IF EXISTS t", "DESTRUCTIVE"),
    ("TRUNCATE t", "DESTRUCTIVE"), ("DELETE FROM t", "DESTRUCTIVE"),
    ("ALTER TABLE t DROP COLUMN c", "DESTRUCTIVE"), ("DROP INDEX IF EXISTS i", "DESTRUCTIVE"),
    ("VACUUM t", "UNCLASSIFIED"),
])
def test_unsafe_statements_flagged(stmt, code):
    assert dac.classify(stmt) == ("VIOLATION", code)


@pytest.mark.parametrize("stmt,kind", [
    ("CREATE TABLE IF NOT EXISTS t (id int)", "create"), ("CREATE INDEX IF NOT EXISTS i ON t (id)", "create"),
    ("CREATE EXTENSION IF NOT EXISTS pgcrypto", "create"),
    ("ALTER TABLE t ADD COLUMN IF NOT EXISTS c int", "add_column"),
    ("DROP TRIGGER IF EXISTS tr ON t", "drop_guarded"), ("CREATE OR REPLACE VIEW v AS SELECT 1", "replace"),
])
def test_idempotent_statements_accepted(stmt, kind):
    assert dac.classify(stmt)[0] == kind


def _write(tmp_path, files):
    for name, body in files.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    return sorted(tmp_path.glob("*.sql"))


def test_bad_file_set_reports_exact_codes(tmp_path):
    paths = _write(tmp_path, {"001_a.sql": "CREATE TABLE IF NOT EXISTS a (id int);",
                              "002_b.sql": "-- only a comment\n", "003_c.sql": "CREATE TABLE c (id int); TRUNCATE a;"})
    rep = dac.check_files(paths)
    assert not rep.ok and rep.violations == [("002_b.sql", 0, "EMPTY_MIGRATION"),
                                             ("003_c.sql", 1, "NOT_DOUBLE_APPLY_SAFE"), ("003_c.sql", 2, "DESTRUCTIVE")]
    assert not dac.check_files([]).ok


@pytest.mark.parametrize("files,code", [
    ({"001_a.sql": "SELECT 1;", "003_c.sql": "SELECT 1;"}, "NUMBERING_GAP"),
    ({"002_a.sql": "SELECT 1;"}, "NUMBERING_GAP"),
    ({"001_a.sql": "SELECT 1;", "001_b.sql": "SELECT 1;"}, "DUPLICATE_NUMBER"),
    ({"001_a.sql": "SELECT 1;", "2_b.sql": "SELECT 1;"}, "BAD_NAME"),
    ({"001_a.sql": "-- nothing"}, "EMPTY"),
    ({"001_a.sql": "BEGIN; CREATE TABLE IF NOT EXISTS a (id int); COMMIT;"}, "OWN_TRANSACTION_CONTROL"),
    ({"001_a.sql": "CREATE TABLE IF NOT EXISTS a (id int);\n-- +migrate Down\n"}, "DOWN_SECTION"),
    ({"001_a.sql": "-- dsn postgresql" + "://app:" + "x" * 12 + "@db.example.test/x\nSELECT 1;"}, "SECRET"),
    ({"001_a.sql": "INSERT INTO a VALUES ('someone@example.test') ON CONFLICT DO NOTHING;"}, "PII"),
    ({"001_a.sql": "INSERT INTO a VALUES ('+0 000 " + "000 0000') ON CONFLICT DO NOTHING;"}, "PII"),
])
def test_boundary_violations(tmp_path, files, code):
    rep = rbg.check_files(_write(tmp_path, files))
    assert not rep.ok and code in {c for _, c in rep.violations}


def test_no_migrations_is_a_violation():
    assert not rbg.check_files([]).ok


@pytest.mark.parametrize("target,applied,ok,why", [
    (1, 2, True, "APP_ROLLBACK_OK_SCHEMA_STAYS"), (2, 2, True, "APP_ROLLBACK_OK_SCHEMA_STAYS"),
    (3, 2, False, "TARGET_NEEDS_NEWER_SCHEMA"), (None, 2, False, "SCHEMA_VERSION_UNKNOWN"),
    (1, -1, False, "SCHEMA_VERSION_UNKNOWN"), (True, 2, False, "SCHEMA_VERSION_UNKNOWN"),
])
def test_app_rollback_never_rolls_schema_back(target, applied, ok, why):
    assert rbg.app_rollback_allowed(target, applied) == (ok, why)


def _catalog(db):
    with db.session() as conn:
        tables = {r["table_name"] for r in conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")}
        cols = conn.execute("SELECT count(*) AS n FROM information_schema.columns WHERE table_schema='public'"
                            ).fetchone()["n"]
        idx = {r["indexname"] for r in conn.execute("SELECT indexname FROM pg_indexes WHERE schemaname='public'")}
        trg = {r["tgname"] for r in conn.execute("SELECT tgname FROM pg_trigger WHERE NOT tgisinternal")}
        rows = conn.execute("SELECT count(*) AS n FROM schema_migrations").fetchone()["n"]
    return tables, cols, idx, trg, rows


def test_real_postgres_double_apply_matches_checker(empty_db):
    apply_migrations(empty_db)
    first = _catalog(empty_db)
    apply_migrations(empty_db)                     # second apply must be a clean no-op
    assert _catalog(empty_db) == first
    created = {s for p in migration_files() for s in split_statements(p.read_text(encoding="utf-8"))}
    parsed_tables = {obj for kind, obj in map(dac.classify, created)
                     if kind == "create" and obj in first[0]}
    assert parsed_tables == first[0]               # every table Postgres has, the parser saw
    assert first[4] == len(migration_files())


def test_checker_never_opens_a_database(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("verifier must stay offline")
    monkeypatch.setattr(psycopg, "connect", boom)
    assert dac.check_dir().ok and rbg.check_dir().ok


@pytest.mark.parametrize("stmt,kind", [
    ("GRANT SELECT ON a, b TO core_os_control", "grant"),
    ("GRANT UPDATE (state, updated_at) ON idempotency_keys TO core_os_control", "grant"),
    ("DO $$ BEGIN IF NOT EXISTS (SELECT 1) THEN CREATE ROLE r NOLOGIN; END IF; END; $$", "guarded_block"),
    ("DO $$ BEGIN CREATE POLICY p ON t USING (true); END; $$", "VIOLATION"),
    ("DO $$ BEGIN IF NOT EXISTS (SELECT 1) THEN DROP TABLE t; END IF; END; $$", "VIOLATION"),
    ("DO $$ BEGIN DELETE FROM t; END; $$", "VIOLATION"),
    ("DO $$ BEGIN ALTER TABLE t DISABLE ROW LEVEL SECURITY; END; $$", "VIOLATION"),
])
def test_grants_and_guarded_blocks_are_classified_fail_closed(stmt, kind):
    assert dac.classify(stmt)[0] == kind
