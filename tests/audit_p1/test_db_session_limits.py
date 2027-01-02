"""AUDIT-1 P1: every engine session (core_os.db.Database) is bounded, so a stuck query cannot pin a Neon connection."""
from __future__ import annotations

import psycopg
import pytest

from core_os.db import Database


def test_session_carries_a_statement_timeout(db):
    with db.session() as conn:
        assert conn.execute("SHOW statement_timeout").fetchone()["statement_timeout"] == "15s"


def test_timeout_is_local_to_the_transaction(db):
    with db.session() as conn:
        conn.execute("SELECT 1")
    with psycopg.connect(db._dsn) as raw:  # a plain connection keeps the server default
        assert raw.execute("SHOW statement_timeout").fetchone()[0] == "0"


def test_a_stuck_statement_is_cancelled(db):
    short = Database(db._dsn, statement_timeout_ms=200)
    with pytest.raises(psycopg.errors.QueryCanceled):
        with short.session() as conn:
            conn.execute("SELECT pg_sleep(5)")


@pytest.mark.parametrize("bad", [0, -1, 600_001, 1.5, "15s", True])
def test_timeout_must_be_a_sane_bound(db, bad):
    with pytest.raises(ValueError):
        Database(db._dsn, statement_timeout_ms=bad)


def test_snapshot_session_is_repeatable_read_read_only_with_the_long_bound(db):
    with db.session(snapshot=True) as conn:
        row = conn.execute("SELECT current_setting('transaction_isolation') AS iso, "
                           "current_setting('transaction_read_only') AS ro, "
                           "current_setting('statement_timeout') AS t").fetchone()
    assert (row["iso"], row["ro"], row["t"]) == ("repeatable read", "on", "10min")
