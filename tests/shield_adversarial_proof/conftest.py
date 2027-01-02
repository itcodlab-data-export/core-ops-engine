"""Real Postgres 16 (default max_connections), the guarded sender and the tenant repositories."""
from __future__ import annotations

import pytest

from tests.db_repositories_integration.conftest import a, b, conns, system  # noqa: F401 - shared fixtures

from .support import Rig


@pytest.fixture(autouse=True)
def no_ambient_config(monkeypatch):
    """The proofs never read a key or address that happens to be set on the machine."""
    for name in ("EAC_ATTEST_KEY", "EAC_ATTEST_KID", "EAC_ALLOWED_ORIGINS", "EAC_ALLOW_LOOPBACK_TEST", "EAC_TENANT_ID",
                 "CONTROL_API_ALLOW_PRIVATE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def rig(db):
    return Rig(db)
