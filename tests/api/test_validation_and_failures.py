"""422 on bad input; 503 with no detail on any service fault."""
import pytest

from api.auth import AuthConfig
from api.control_plane import create_app
from api.errors import Expired

from .conftest import ENV, client_for
from .fakes import KEY
from .routes import ALL, READS, WRITES

BAD = [
    ("/kill-switch", {}), ("/kill-switch", {"engaged": True}), ("/kill-switch", {"engaged": "true", "reason": "drill"}),
    ("/kill-switch", {"engaged": 1, "reason": "drill"}), ("/kill-switch", {"engaged": True, "reason": "   "}),
    ("/kill-switch", {"engaged": True, "reason": "drill", "role": "ADMIN"}),
    ("/kill-switch", {"engaged": True, "reason": "x" * 501}),
    ("/channels/mail/pause", {"action": "STOP", "reason": "drill"}), ("/channels/mail/pause", {"action": "PAUSE"}),
    ("/channels/Bad%20Name/pause", {"action": "PAUSE", "reason": "drill"}),
    ("/reconciliation/job-1/resolve", {"action": "CONFIRM"}),
    ("/reconciliation/job-1/resolve", {"action": "CONFIRM", "idempotency_key": "ik_short"}),
    ("/reconciliation/job-1/resolve", {"action": "RETRY", "idempotency_key": KEY}),
    ("/reconciliation/a@b.test/resolve", {"action": "CONFIRM", "idempotency_key": KEY}),
    ("/approvals/hitl_1/action", {"action": "APPROVE"}),
    ("/approvals/hitl_1/action", {"action": "REQUEST_TOKEN", "review_token": "z" * 20}),
    ("/onboarding/start", {"channel": "mail", "account_ref": "acct-2"}),
    ("/onboarding/start", {"channel": "mail", "account_ref": "acct-2", "owner_authorized": False}),
    ("/onboarding/start", {"channel": "mail", "account_ref": "a@b.test", "owner_authorized": True}),
]


@pytest.mark.parametrize("path,body", BAD)
def test_bad_input_is_422_and_changes_nothing(admin, ports, path, body):
    r = admin.post(path, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR" and r.json()["error"]["fields"]
    assert ports.audit.rows == []


def test_422_never_echoes_input(admin):
    secret = "s3cret-review-token-value"
    r = admin.post("/approvals/hitl_1/action", json={"action": "NOPE", "review_token": secret})
    assert r.status_code == 422 and secret not in r.text


@pytest.mark.parametrize("method,path,body", ALL)
def test_unplugged_services_are_503(method, path, body):
    client = client_for(create_app(auth=AuthConfig.from_env(ENV)), "ADMIN")
    r = client.request(method, path, json=body)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "SERVICE_NOT_CONFIGURED")


PORT_OF = {"/overview": ("overview", "read"), "/gates": ("gate_state", "read"), "/channels": ("channels", "read"),
           "/reconciliation": ("reconciliation", "read"), "/approvals": ("approvals", "tickets"), "/ops": ("ops", "read")}


@pytest.mark.parametrize("path", READS)
def test_port_crash_is_503_without_detail(auditor, ports, monkeypatch, path):
    def boom(*_):
        raise RuntimeError("host=db.internal password=hunter2")
    name, method = PORT_OF[path]
    monkeypatch.setattr(getattr(ports, name), method, boom)
    r = auditor.get(path)
    assert r.status_code == 503 and "hunter2" not in r.text and r.json()["error"]["code"] == "SERVICE_UNAVAILABLE"


@pytest.mark.parametrize("path", READS)
@pytest.mark.parametrize("answer", [None, {"unexpected": 1}])
def test_port_garbage_is_503(app, ports, monkeypatch, path, answer):
    name, method = PORT_OF[path]
    monkeypatch.setattr(getattr(ports, name), method, lambda *_: answer)
    r = client_for(app, "AUDITOR", raise_server_exceptions=False).get(path)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "SERVICE_DATA_INVALID")


def test_incomplete_ops_or_adapters_are_503(auditor, ports):
    ports.ops.systems, ports.channels.adapter_count = ("AMB", "BDB"), 4
    assert [auditor.get(p).status_code for p in ("/ops", "/channels")] == [503, 503]


@pytest.mark.parametrize("path,body", WRITES)
def test_wrong_audit_row_is_never_reported_as_success(admin, ports, monkeypatch, path, body):
    real = ports.audit.write
    monkeypatch.setattr(ports.audit, "write", lambda i: real(i.model_copy(update={"target": "something-else"})))
    r = admin.post(path, json=body)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "AUDIT_MISMATCH")


def test_expired_ticket_is_410(operator, ports, monkeypatch):
    def expired(*_):
        raise Expired("TICKET_EXPIRED")
    monkeypatch.setattr(ports.approvals, "act", expired)
    r = operator.post("/approvals/hitl_1/action", json={"action": "REQUEST_TOKEN"})
    assert (r.status_code, r.json()["error"]["code"]) == (410, "TICKET_EXPIRED")


def test_audit_record_is_immutable(admin, ports):
    admin.post("/kill-switch", json={"engaged": True, "reason": "drill"})
    with pytest.raises(Exception, match="frozen"):
        ports.audit.rows[0].reason = "edited"
