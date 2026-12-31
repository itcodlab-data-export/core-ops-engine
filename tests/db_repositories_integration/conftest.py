"""Real PostgreSQL: every test gets its own database with migrations + the proposed control schema."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from core_os.db_repositories.connection_pool import NeonConnections, apply_control_schema
from core_os.db_repositories.control_read_repo import ControlReadRepo
from core_os.db_repositories.control_system_repo import ControlSystemRepo
from core_os.db_repositories.control_write_repo import ControlWriteRepo
from core_os.tenant_guard.admin_audit_chain import AuditActor

RAW_TOKEN = "test-admin-" + "x" * 32
ADMIN = AuditActor.from_token("ADMIN", RAW_TOKEN)
OPERATOR = AuditActor.from_token("OPERATOR", "test-operator-" + "x" * 32)


@pytest.fixture()
def conns(db):
    conns = NeonConnections(db._dsn)
    apply_control_schema(conns)
    return conns


@pytest.fixture()
def system(conns):
    system = ControlSystemRepo(conns)
    system.assign_branch("mail-b1", "tenant-a")
    system.assign_branch("mail-b2", "tenant-b")
    return system


@pytest.fixture()
def a(conns, system):
    return SimpleNamespace(read=ControlReadRepo(conns, "tenant-a"), write=ControlWriteRepo(conns, "tenant-a"))


@pytest.fixture()
def b(conns, system):
    return SimpleNamespace(read=ControlReadRepo(conns, "tenant-b"), write=ControlWriteRepo(conns, "tenant-b"))
