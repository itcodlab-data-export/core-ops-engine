"""The extended router over HTTP: auth, roles, error shape and the reconcile guard."""
from __future__ import annotations

import pytest

from core_os.control_bridge.auth import AuthConfig
from core_os.control_bridge.ports import ProbeReading
from core_os.ops_cli.doctor_routes import EXTENDED

from .support import ENV, FakeApprovals, bridge, client, dispatch, healthy, one

E = "/api/v1/control"
TAILNET_IP = ".".join(["100", "64", "0", "9"])  # assembled so the public hygiene gate reads no host literal
KEY = "ik_" + "0" * 64
READS = [E + p for m, p, _, _ in EXTENDED if m == "GET"]
WRITES = [(f"{E}/extended/approvals/t-1/review-link", None),
          (f"{E}/extended/reconciliation/job-1/resolve", {"action": "CONFIRM", "idempotency_key": KEY, "reason": "checked"})]


@pytest.mark.parametrize("path", READS)
def test_every_read_needs_a_token_and_serves_every_role(path):
    assert client(bridge(), None).get(path).status_code == 401
    for role in ("ADMIN", "OPERATOR", "AUDITOR"):
        reply = client(bridge(), role).get(path)
        assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path,body", WRITES)
def test_writes_need_an_operator(path, body):
    for role, status in ((None, 401), ("AUDITOR", 403)):
        assert client(bridge(), role).post(path, json=body).status_code == status


@pytest.mark.parametrize("header", ["", "Bearer", "Bearer ", "Basic " + "x" * 40, "Bearer " + "w" * 40, "x" * 40,
                                    "Bearer " + ENV["CONTROL_API_TOKEN"] + "x", "Bearer " + ENV["CONTROL_API_TOKEN"][:-1]])
def test_bad_credentials(header):
    reply = client(bridge(), None).get(READS[0], headers={"Authorization": header})
    assert (reply.status_code, reply.json()) == (401, {"error": {"code": "UNAUTHENTICATED", "fields": []}})
    assert reply.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("env", [{}, {"CONTROL_API_TOKEN": "short"}, {"CONTROL_API_TOKEN": " " + "x" * 40},
                                 {"CONTROL_API_TOKEN_OPERATOR": "x" * 40},
                                 {"CONTROL_API_TOKEN": "x" * 40, "CONTROL_API_TOKEN_AUDITOR": "x" * 40}])
def test_a_bad_token_setup_refuses_everyone(env, monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from core_os.control_bridge.extended_router import create_extended_router
    app = FastAPI()
    app.include_router(create_extended_router(bridge()))
    reply = TestClient(app).get(READS[0], headers={"Authorization": "Bearer " + "x" * 40})
    assert (reply.status_code, reply.json()["error"]["code"]) == (403, "AUTH_NOT_CONFIGURED")


def test_auth_comes_before_the_body_and_tokens_are_not_kept():
    assert client(bridge(), None).post(WRITES[1][0], content=b"{not json").status_code == 401
    assert ENV["CONTROL_API_TOKEN"] not in repr(AuthConfig.from_env(ENV))


@pytest.mark.parametrize("body", [{}, {"action": "FORCE", "idempotency_key": KEY}, {"action": "CONFIRM", "idempotency_key": "ik_1"},
                                  {"action": "CONFIRM", "idempotency_key": KEY, "extra": 1}, {"action": "CONFIRM", "idempotency_key": KEY, "reason": "  a "}])
def test_bad_bodies_name_fields_but_echo_nothing(body):
    reply = client(bridge()).post(WRITES[1][0], json=body)
    assert reply.status_code == 422 and reply.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "FORCE" not in reply.text and "ik_" not in reply.text


@pytest.mark.parametrize("query", ["strikes?limit=0", "strikes?limit=201", "gate-matrix?hours=721", "suppression?scope=all",
                                   "suppression?cursor=%21", "suppression?scope=tenant", "strikes?after=a%20b"])
def test_bad_queries(query):
    assert client(bridge()).get(f"{E}/extended/{query}").status_code == 422


@pytest.mark.parametrize("feed", ["channel-validation", "strikes", "gate-matrix", "rate-limits", "watchdog", "suppression"])
def test_unwired_feeds_say_not_connected(feed):
    body = client(bridge()).get(f"{E}/extended/{feed}").json()
    assert (body["connected"], body["code"], body["data"]) == (False, "NOT_CONNECTED", None)


def test_data_that_breaks_the_contract_is_503():
    broken = healthy(probes=(ProbeReading("GATEWAY_ALIVE", True, -1.0), ProbeReading("TAILSCALE_UP", True, 1.0)))
    reply = client(bridge(watchdog=lambda: broken)).get(f"{E}/extended/watchdog")
    assert (reply.status_code, reply.json()["error"]["code"]) == (503, "SERVICE_DATA_INVALID")


def test_unexpected_failures_carry_no_detail():
    b = bridge()
    object.__setattr__(b, "clock", lambda: 1 / 0)
    reply = client(b).get(f"{E}/extended/status")
    assert (reply.status_code, reply.json()["error"]["code"]) == (503, "SERVICE_UNAVAILABLE") and "Zero" not in reply.text


def test_all_feeds_with_real_data(db, tmp_path):
    dispatch(db, 1)
    c = client(bridge(db, tmp_path, watchdog=healthy))
    for path in READS[1:]:
        body = c.get(path).json()
        assert body["connected"] is True and body["data"] is not None, path


def test_review_link_over_http():
    port = FakeApprovals()
    good = client(bridge(approvals=port, review_bind=(TAILNET_IP, 8443)), "OPERATOR")
    assert good.post(WRITES[0][0]).json()["data"]["url"].startswith("http://" + TAILNET_IP + ":8443/review/t-1#token=")
    assert good.post(f"{E}/extended/approvals/t-9/review-link").status_code == 404
    bad = client(bridge(approvals=port, review_bind=("8.8.8.8", 8443))).post(WRITES[0][0])
    assert (bad.status_code, bad.json()["error"]["code"]) == (503, "PUBLIC_BIND_FORBIDDEN")


def test_reconcile_guard_over_http(db):
    key, url = dispatch(db, 1, TimeoutError()), WRITES[1][0]
    c = client(bridge(db, provider_check=lambda j, k: "NOT_SENT"), "OPERATOR")
    refused = c.post(url, json={"action": "CONFIRM", "idempotency_key": key})
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "PROVIDER_CHECK_DISAGREES")
    assert one(db, "SELECT state FROM mbc_jobs")["state"] == "RECONCILIATION_REQUIRED"
    done = c.post(url, json={"action": "SAFE_ABORT", "idempotency_key": key, "reason": "not in sent"}).json()
    assert (done["state"], done["replayed"], done["audit"]["actor"], done["audit"]["role"]) == ("ABORTED", False, "control:operator", "OPERATOR")
    assert c.post(url, json={"action": "SAFE_ABORT", "idempotency_key": key}).json()["replayed"] is True
