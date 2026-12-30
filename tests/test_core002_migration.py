"""CORE-002: canonical schema, double-apply idempotent migration."""
import re

import psycopg
import pytest

from core_os.db import apply_migrations, migration_files

TABLES = {"account_pools", "mbc_jobs", "global_suppression", "suppression_version_counter", "prospect_locks",
          "policy_decisions", "idempotency_keys", "execution_ledger", "transactional_outbox",
          "inbox_deduplication", "raw_leads_intake", "branch_memories", "dev_memory_events",
          "schema_migrations"}


def snapshot(db):
    with db.session() as conn:
        cols = conn.execute("SELECT table_name, column_name, data_type, is_nullable, column_default "
                            "FROM information_schema.columns WHERE table_schema='public' "
                            "ORDER BY 1,2").fetchall()
        idx = conn.execute("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname='public' "
                           "ORDER BY 1").fetchall()
        cons = conn.execute("SELECT conname, pg_get_constraintdef(oid) AS d FROM pg_constraint "
                            "WHERE connamespace='public'::regnamespace ORDER BY 1").fetchall()
        trg = conn.execute("SELECT tgname FROM pg_trigger WHERE NOT tgisinternal ORDER BY 1").fetchall()
        mig = conn.execute("SELECT version, checksum FROM schema_migrations ORDER BY 1").fetchall()
        ctr = conn.execute("SELECT * FROM suppression_version_counter").fetchall()
    return cols, idx, cons, trg, mig, ctr


def test_double_apply_is_idempotent(empty_db):
    apply_migrations(empty_db)
    first = snapshot(empty_db)
    apply_migrations(empty_db)  # second apply: no error, no drift
    apply_migrations(empty_db)  # third for good measure
    assert snapshot(empty_db) == first


def test_all_canonical_tables_exist(empty_db):
    apply_migrations(empty_db)
    with empty_db.session() as conn:
        names = {r["table_name"] for r in conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema='public'").fetchall()}
    assert TABLES <= names


def test_required_columns(empty_db):
    apply_migrations(empty_db)
    want = {
        "mbc_jobs": {"job_id", "branch", "account_id", "prospect_key", "state", "fencing_token",
                     "lease_generation_id", "lease_owner", "lease_expires_at", "payload_json", "updated_at"},
        "account_pools": {"status", "track", "carrier", "trust_score", "cooldown_until", "lease_owner",
                          "lease_expires_at"},
        "global_suppression": {"contact_hmac", "reason", "source", "suppression_version", "created_at"},
        "prospect_locks": {"prospect_key", "locked_by_branch", "locked_by_job_id", "fencing_token", "expires_at"},
        "policy_decisions": {"decision", "rule_triggered", "jurisdiction", "suppression_version", "permit_id",
                             "decided_at"},
        "idempotency_keys": {"idempotency_key", "job_id", "state", "provider_msg_id", "created_at", "updated_at"},
        "transactional_outbox": {"outbox_id", "event_id", "topic", "payload_json", "status", "retry_count",
                                 "dlq_reason", "created_at", "processed_at"},
        "inbox_deduplication": {"event_id", "source", "event_ts", "processed_at"},
    }
    with empty_db.session() as conn:
        for table, cols in want.items():
            got = {r["column_name"] for r in conn.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name=%s", (table,)).fetchall()}
            assert cols <= got, (table, cols - got)
        ft = conn.execute("SELECT data_type, is_nullable, column_default FROM information_schema.columns "
                          "WHERE table_name='mbc_jobs' AND column_name='fencing_token'").fetchone()
    assert ft["data_type"] == "bigint" and ft["is_nullable"] == "NO" and ft["column_default"] == "0"


def test_migration_text_is_forward_safe():
    for path in migration_files():
        sql = re.sub(r"--[^\n]*", "", path.read_text())
        creates = re.findall(r"CREATE\s+(?:UNIQUE\s+)?(TABLE|INDEX|SEQUENCE)\s+(?!IF NOT EXISTS)", sql, re.I)
        assert creates == [], f"{path.name}: CREATE without IF NOT EXISTS"
        assert not re.search(r"^\s*(DROP|TRUNCATE|DELETE)\b", sql, re.I | re.M)


def test_contact_hmac_unique_and_version_counter_single_row(db):
    with db.session() as conn:
        conn.execute("INSERT INTO global_suppression (contact_hmac, reason, source, suppression_version) "
                     "VALUES ('h1','OPT_OUT','operator',1)")
    with pytest.raises(psycopg.errors.UniqueViolation):
        with db.session() as conn:
            conn.execute("INSERT INTO global_suppression (contact_hmac, reason, source, suppression_version) "
                         "VALUES ('h1','OPT_OUT','operator',2)")
    with pytest.raises(psycopg.errors.CheckViolation):
        with db.session() as conn:
            conn.execute("INSERT INTO suppression_version_counter (id, version) VALUES (2, 0)")


@pytest.mark.parametrize("table", ["policy_decisions", "execution_ledger"])
def test_audit_tables_are_append_only(db, table):
    with db.session() as conn:
        if table == "policy_decisions":
            conn.execute("INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction) "
                         "VALUES ('j','ALLOW','r','US')")
        else:
            conn.execute("INSERT INTO execution_ledger (job_id, idempotency_key, from_state, to_state, fencing_token) "
                         "VALUES ('j','k','PENDING','DISPATCHING',1)")
    for sql in (f"UPDATE {table} SET job_id = 'x'", f"DELETE FROM {table}", f"TRUNCATE {table}"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with db.session() as conn:
                conn.execute(sql)
    with db.session() as conn:
        assert conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"] == 1


def test_ledger_rejects_illegal_transition(db):
    with pytest.raises(psycopg.errors.CheckViolation):
        with db.session() as conn:  # skipping DISPATCHING / blind UNKNOWN->DISPATCHING retry
            conn.execute("INSERT INTO execution_ledger (job_id, idempotency_key, from_state, to_state, fencing_token) "
                         "VALUES ('j','k','UNKNOWN','DISPATCHING',1)")


def test_checksum_drift_is_refused(empty_db, tmp_path, monkeypatch):
    import core_os.db as dbmod
    src = migration_files()[0]
    copy = tmp_path / src.name
    copy.write_text(src.read_text())
    monkeypatch.setattr(dbmod, "MIGRATIONS_DIR", tmp_path)
    apply_migrations(empty_db)
    copy.write_text(src.read_text() + "\n-- edited after apply\n")
    with pytest.raises(RuntimeError, match="checksum drift"):
        apply_migrations(empty_db)
