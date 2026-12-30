"""Auth fails closed; roles come from the server side."""
import pytest

from api.auth import AuthConfig
from api.control_plane import create_app

from .conftest import ENV, client_for
from .routes import ALL, READS, WRITES

ADMIN = ENV["CONTROL_API_TOKEN"]


def code(response):
    return response.json()["error"]["code"]


@pytest.mark.parametrize("method,path,body", ALL)
def test_no_token_is_401_everywhere(anon, ports, method, path, body):
    r = anon.request(method, path, json=body)
    assert (r.status_code, code(r), r.headers["www-authenticate"]) == (401, "UNAUTHENTICATED", "Bearer")
    assert ports.audit.rows == []


@pytest.mark.parametrize("header", ["", "Bearer", "Bearer ", "Basic " + ADMIN, ADMIN, "Bearer wrong",
                                    f"Bearer {ADMIN}x", f"Bearer {ADMIN[:-1]}", f"Bearer  {ADMIN}"])
def test_bad_credentials_are_401(anon, header):
    assert anon.get("/overview", headers={"Authorization": header}).status_code == 401


def test_non_ascii_token_is_401(anon):
    assert anon.get("/overview", headers={"Authorization": "Bearer \u00e9".encode("latin-1")}).status_code == 401


@pytest.mark.parametrize("env", [
    {}, {"CONTROL_API_TOKEN": ""}, {"CONTROL_API_TOKEN": "short"},
    {k: v for k, v in ENV.items() if k != "CONTROL_API_TOKEN"},
    {**ENV, "CONTROL_API_TOKEN_AUDITOR": ADMIN}, {**ENV, "CONTROL_API_TOKEN_OPERATOR": "short"},
])
@pytest.mark.parametrize("role", ["ADMIN", "OPERATOR", "AUDITOR"])
def test_missing_or_invalid_server_config_is_403_for_everyone(env, role):
    r = client_for(create_app(auth=AuthConfig.from_env(env)), role).get("/overview")
    assert (r.status_code, code(r)) == (403, "AUTH_NOT_CONFIGURED")


def test_app_reads_the_environment_by_default(monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    assert client_for(create_app(), "ADMIN").get("/overview").status_code == 403
    monkeypatch.setenv("CONTROL_API_TOKEN", ADMIN)
    assert client_for(create_app(), "ADMIN").get("/overview").status_code == 503  # authenticated, no services


def test_role_claims_from_the_client_are_ignored(auditor, ports):
    r = auditor.post("/kill-switch?role=ADMIN", json=WRITES[0][1], headers={"X-Role": "ADMIN"})
    assert (r.status_code, code(r), ports.kill_switch.engaged) == (403, "ROLE_NOT_ALLOWED", False)


@pytest.mark.parametrize("path,body", WRITES)
def test_auditor_cannot_write(auditor, ports, path, body):
    assert auditor.post(path, json=body).status_code == 403
    assert ports.audit.rows == []


@pytest.mark.parametrize("path", READS)
def test_auditor_can_read(auditor, path):
    assert auditor.get(path).status_code == 200


def test_operator_cannot_touch_the_kill_switch_but_can_do_the_rest(operator, ports):
    assert operator.post(*WRITES[0][:1], json=WRITES[0][1]).status_code == 403
    assert ports.kill_switch.engaged is False
    assert [operator.post(p, json=b).status_code for p, b in WRITES[1:]] == [200, 200, 200, 202]


def test_auth_runs_before_body_parsing_and_routing(anon):
    assert anon.post("/kill-switch", content=b"{not json").status_code == 401
    assert anon.get("/no-such-route").status_code == 401


def test_config_repr_shows_no_digest():
    assert "digest" not in repr(AuthConfig.from_env(ENV)) and ADMIN not in repr(AuthConfig.from_env(ENV))
