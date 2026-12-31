"""Migration double-apply + rollback verifier over the real migrations/ (read-only)."""
import pytest

from core_os import db as core_db
from core_os.chaos_drills import migration_guard as mg
from core_os.chaos_drills import schema_fingerprint as fp
from core_os.chaos_drills.sql_split import is_tx_control, split_statements


def test_static_scan_of_real_migrations_is_clean():
    rep = mg.static_scan()
    assert rep.verdict == "PASS", rep.issues
    assert rep.files == [p.name for p in core_db.migration_files()]
    assert all(n >= 3 for n in rep.statements.values())  # every file parsed into real statements


def test_splitter_handles_dollar_bodies_quotes_and_comments():
    sql = ("-- a; comment\nCREATE TABLE IF NOT EXISTS t (x TEXT DEFAULT 'a;b''c');\n"
           "CREATE OR REPLACE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n RETURN NULL;\nEND;\n$$;\n"
           "/* block; */ SELECT 1")
    stmts = split_statements(sql)
    assert len(stmts) == 3 and "'a;b''c'" in stmts[0] and stmts[1].endswith("$$")
    assert not any(is_tx_control(s) for s in stmts)
    assert is_tx_control("BEGIN") and is_tx_control("commit") and is_tx_control("SAVEPOINT s1")


def test_static_scan_flags_unsafe_files(tmp_path):
    bad = tmp_path / "999_bad.sql"
    bad.write_text("BEGIN;\nCREATE TABLE t (x int);\nCREATE INDEX i ON t (x);\nDROP TABLE t;\n"
                   "ALTER TABLE t DROP COLUMN x;\nCREATE FUNCTION g() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;\n"
                   "DELETE FROM t;\nCOMMIT;\n", encoding="utf-8")
    issues = mg.static_scan([bad]).issues
    text = "\n".join(issues)
    assert text.count("transaction control") == 2 and text.count("destructive") == 3
    assert text.count("IF NOT EXISTS") == 2 and "OR REPLACE" in text


def test_double_apply_is_a_no_op(empty_db):
    rep = mg.verify_double_apply(empty_db)
    assert rep.verdict == "PASS", rep.issues
    assert len(rep.fingerprints) == 3 and len(set(rep.fingerprints)) == 1
    assert rep.counts["tables"] >= 15 and rep.counts["triggers"] >= 8 and rep.counts["functions"] >= 1


def test_rollback_at_every_statement_boundary_leaves_no_trace(empty_db):
    rep = mg.verify_rollback(empty_db)
    assert rep.verdict == "PASS", (rep.issues, rep.rollback_leaks)
    assert rep.rollback_points == sum(rep.statements.values())


def test_incremental_and_bulk_apply_give_the_same_schema(empty_db, db):
    inc = mg.verify_rollback(empty_db).fingerprints[-1]
    with db.session() as conn:
        bulk = fp.digest(fp.snapshot(conn))
    assert inc == bulk


def test_checksum_drift_and_ghost_versions_are_detected(db):
    assert mg.verify_checksums(db) == []
    with db.session() as conn:
        conn.execute("UPDATE schema_migrations SET checksum = 'tampered' WHERE version = '001_core_os_schema'")
        conn.execute("INSERT INTO schema_migrations (version, checksum) VALUES ('999_ghost', 'x')")
    assert mg.verify_checksums(db) == ["checksum drift: 001_core_os_schema", "unknown version recorded: 999_ghost"]
    with pytest.raises(RuntimeError, match="checksum drift"):
        core_db.apply_migrations(db)


def test_missing_version_is_reported(db):
    with db.session() as conn:
        conn.execute("DELETE FROM schema_migrations WHERE version = '002_shield'")
    assert mg.verify_checksums(db) == ["not applied: 002_shield"]


def test_fingerprint_sees_any_schema_change(db):
    with db.session() as conn:
        before = fp.digest(fp.snapshot(conn))
        conn.execute("CREATE TABLE IF NOT EXISTS drill_probe (x int)")
        after = fp.digest(fp.snapshot(conn))
    assert before != after
