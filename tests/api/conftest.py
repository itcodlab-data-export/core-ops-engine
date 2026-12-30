from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from api.auth import AuthConfig
from api.control_plane import create_app
from api.ports import ControlServices

from . import fakes, fakes_people

ENV = {"CONTROL_API_TOKEN": "test-admin-" + "x" * 32, "CONTROL_API_TOKEN_OPERATOR": "test-operator-" + "x" * 32,
       "CONTROL_API_TOKEN_AUDITOR": "test-auditor-" + "x" * 32}
BASE = "/api/v1/control"


@pytest.fixture()
def ports():
    audit = fakes.Audit()
    return SimpleNamespace(
        audit=audit, overview=fakes.Overview(), kill_switch=fakes.KillSwitch(audit), sync_push=fakes.SyncPush(),
        gate_state=fakes.GateState(audit), reconciliation=fakes.Reconciliation(audit),
        approvals=fakes_people.Approvals(audit), channels=fakes_people.Channels(audit), ops=fakes_people.Ops())


@pytest.fixture()
def app(ports):
    slots = {k: v for k, v in vars(ports).items() if k != "audit"}
    return create_app(ControlServices(**slots, clock=lambda: fakes.NOW), AuthConfig.from_env(ENV))


def client_for(app, role: str | None, **kwargs) -> TestClient:
    name = {"ADMIN": "CONTROL_API_TOKEN", "OPERATOR": "CONTROL_API_TOKEN_OPERATOR",
            "AUDITOR": "CONTROL_API_TOKEN_AUDITOR"}.get(role)
    headers = {"Authorization": f"Bearer {ENV[name]}"} if name else {}
    return TestClient(app, base_url="http://api.test" + BASE, headers=headers, **kwargs)


@pytest.fixture()
def admin(app):
    return client_for(app, "ADMIN")


@pytest.fixture()
def operator(app):
    return client_for(app, "OPERATOR")


@pytest.fixture()
def auditor(app):
    return client_for(app, "AUDITOR")


@pytest.fixture()
def anon(app):
    return client_for(app, None)
