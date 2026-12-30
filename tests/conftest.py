"""Real PostgreSQL for every test (no mocks for SQL). Each test gets a fresh
database cloned from a migrated template. Skips and xfails are forbidden:
the session fails if any test is skipped, xfailed or xpassed."""
from __future__ import annotations

import os
import uuid

import psycopg
import pytest

from core_os.db import Database, apply_migrations
from core_os.eac import InMemoryEAC

ADMIN_DSN = os.environ.get("CORE_OS_TEST_DSN", "host=127.0.0.1 port=5432 user=postgres dbname=postgres")
TEMPLATE = f"core_os_tpl_{os.getpid()}"


def _dsn_for(dbname: str) -> str:
    info = psycopg.conninfo.conninfo_to_dict(ADMIN_DSN)
    info["dbname"] = dbname
    return psycopg.conninfo.make_conninfo(**info)


def _admin(sql: str) -> None:
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(sql)


@pytest.fixture(scope="session")
def template_db():
    _admin(f"DROP DATABASE IF EXISTS {TEMPLATE}")
    _admin(f"CREATE DATABASE {TEMPLATE}")
    apply_migrations(Database(_dsn_for(TEMPLATE)))
    yield TEMPLATE
    _admin(f"DROP DATABASE IF EXISTS {TEMPLATE} WITH (FORCE)")


@pytest.fixture()
def empty_db():
    name = f"core_os_empty_{uuid.uuid4().hex[:10]}"
    _admin(f"CREATE DATABASE {name}")
    yield Database(_dsn_for(name))
    _admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture()
def db(template_db):
    name = f"core_os_t_{uuid.uuid4().hex[:10]}"
    _admin(f"CREATE DATABASE {name} TEMPLATE {template_db}")
    yield Database(_dsn_for(name))
    _admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


class Clock:
    """Controllable wall clock in ms for the in-memory EAC."""

    def __init__(self) -> None:
        import time
        self.offset = 0
        self._time = time

    def __call__(self) -> int:
        return int(self._time.time() * 1000) + self.offset


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def eac(clock):
    return InMemoryEAC(clock_ms=clock)


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    bad = {k: len(terminalreporter.stats.get(k, [])) for k in ("skipped", "xfailed", "xpassed")}
    if any(bad.values()):
        terminalreporter.write_line(f"FORBIDDEN outcomes: {bad}", red=True)


def pytest_sessionfinish(session, exitstatus):
    tr = session.config.pluginmanager.get_plugin("terminalreporter")
    if tr is not None and any(tr.stats.get(k) for k in ("skipped", "xfailed", "xpassed")):
        session.exitstatus = 1
