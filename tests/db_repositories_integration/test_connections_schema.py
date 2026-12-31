"""Connection lifecycle and the proposed schema."""
import re
import uuid

import psycopg
import pytest

from core_os.db import Database, apply_migrations
from core_os.db_repositories import connection_pool as cp
from core_os.db_repositories import errors as e
from tests.conftest import _admin, _dsn_for

from .conftest import ADMIN
from .flows import scalar


@pytest.mark.parametrize("dsn", [None, "", "   "])
def test_no_dsn_fails_closed(dsn):
    with pytest.raises(e.RepositoryNotConfiguredError, match="DATABASE_NOT_CONFIGURED"):
        cp.NeonConnections(dsn)
    with pytest.raises(e.RepositoryNotConfiguredError):
        cp.NeonConnections.from_env({} if dsn is None else {"NEON_DSN": dsn})


def flaky(failures, real_dsn):
    calls = []

    def connect(dsn, **kwargs):
        calls.append(kwargs)
        if len(calls) <= failures:
            raise psycopg.OperationalError("host=db.internal is waking up")
        return psycopg.connect(real_dsn, **kwargs)
    return calls, connect


def test_cold_start_is_retried_then_works(db):
    calls, connect = flaky(2, db._dsn)
    waits = []
    with cp.NeonConnections("x", connect=connect, sleep=waits.append).session() as conn:
        assert conn.execute("SHOW statement_timeout").fetchone()["statement_timeout"] == "15s"
    assert len(calls) == 3 and waits == [0.5, 1.0] and calls[0]["connect_timeout"] == 10


def test_three_failures_stop_without_leaking_the_host(db):
    calls, connect = flaky(9, db._dsn)
    conns = cp.NeonConnections("host=db.internal", connect=connect, sleep=lambda _: None)
    with pytest.raises(e.RepositoryUnavailableError) as err, conns.session():
        pass
    assert len(calls) == 3 and "internal" not in f"{err.value}{conns!r}"


def test_statement_error_is_not_retried_and_connection_closes(db):
    calls, connect = flaky(0, db._dsn)
    conns = cp.NeonConnections("x", connect=connect)
    with pytest.raises(e.RepositoryUnavailableError) as err, conns.session() as conn:
        conn.execute("SELECT 'secret-value'::int")
    assert len(calls) == 1 and "secret-value" not in str(err.value) and conn.closed


def test_error_rolls_the_block_back(conns, system, db):
    with pytest.raises(e.RepositoryUnavailableError), conns.session() as conn:
        conn.execute("INSERT INTO tenant_branches (branch, tenant_id) VALUES ('mail-b9','tenant-z')")
        conn.execute("SELECT 1/0")
    assert scalar(db, "SELECT count(*) FROM tenant_branches WHERE branch = 'mail-b9'") == 0


def test_schema_applies_twice_and_follows_the_migration_rules(conns):
    assert cp.apply_control_schema(conns) == ["003_control_plane", "004_control_plane_rls"]
    for path in (cp.SCHEMA_DIR / f"{n}.sql" for n in cp.CONTROL_SCHEMA):
        sql = re.sub(r"--[^\n]*", "", path.read_text())
        assert not re.search(r"^\s*(DROP|TRUNCATE|DELETE)\b", sql, re.I | re.M)
        assert not re.search(r"CREATE\s+(UNIQUE\s+)?(TABLE|INDEX)\s+(?!IF NOT EXISTS)", sql, re.I)


def test_works_for_an_owner_that_is_not_superuser(template_db):
    """Neon's login role owns the tables but is no superuser."""
    login, name = f"owner_{uuid.uuid4().hex[:8]}", f"core_os_o_{uuid.uuid4().hex[:8]}"
    _admin("DO $$ BEGIN CREATE ROLE core_os_control NOLOGIN NOINHERIT; EXCEPTION WHEN duplicate_object THEN NULL; END $$")
    _admin(f"CREATE ROLE {login} LOGIN CREATEROLE")
    _admin(f"GRANT core_os_control TO {login} WITH ADMIN OPTION")
    _admin(f"CREATE DATABASE {name} OWNER {login}")
    info = psycopg.conninfo.conninfo_to_dict(_dsn_for(name)) | {"user": login}
    dsn = psycopg.conninfo.make_conninfo(**info)
    try:
        _admin_in(name, f"ALTER SCHEMA public OWNER TO {login}")
        apply_migrations(Database(dsn))
        conns = cp.NeonConnections(dsn)
        cp.apply_control_schema(conns)
        cp.apply_control_schema(conns)
        from core_os.db_repositories.control_write_repo import ControlWriteRepo
        assert ControlWriteRepo(conns, "tenant-a").toggle_kill_switch(True, ADMIN, "drill").audit.seq == 1
    finally:
        _admin(f"DROP DATABASE {name} WITH (FORCE)")
        _admin(f"DROP ROLE {login}")


def _admin_in(dbname, sql):
    with psycopg.connect(_dsn_for(dbname), autocommit=True) as conn:
        conn.execute(sql)
