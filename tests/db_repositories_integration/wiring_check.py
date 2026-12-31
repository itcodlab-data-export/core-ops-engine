"""End to end: the C2 API on these repositories on real PostgreSQL.

Needs api/, which is not on this branch, so the name keeps it out of normal collection. The
dry run calls it by path on the merged tree. After Master Shift rename it to test_wiring.py.
"""
import re

import pytest
from fastapi.testclient import TestClient

from core_os.db_repositories.api_bridge import build_control_services, create_control_app
from core_os.db_repositories.errors import RepositoryNotConfiguredError
from core_os.tenant_guard.audit_verify import verify_chain

from .flows import execute, scalar, unknown_send

BASE = "/api/v1/control"
READS = ("/overview", "/gates", "/reconciliation?limit=120", "/approvals", "/channels", "/ops")


@pytest.fixture()
def env(db):
    return {"NEON_DSN": db._dsn, "CONTROL_TENANT_ID": "tenant-a", "CONTROL_API_TOKEN": "test-admin-" + "x" * 32,
            "CONTROL_API_TOKEN_OPERATOR": "test-operator-" + "x" * 32,
            "CONTROL_API_TOKEN_AUDITOR": "test-auditor-" + "x" * 32, "CONTROL_API_LOCKOUT_KEY": "test-lockout-" + "k" * 32}


def client(app, env, role="ADMIN"):
    name = "CONTROL_API_TOKEN" + ("" if role == "ADMIN" else f"_{role}")
    return TestClient(app, base_url="http://api.test" + BASE, headers={"Authorization": f"Bearer {env[name]}"})


@pytest.fixture()
def admin(conns, system, env):
    return client(create_control_app(env), env)


def test_empty_database_answers_every_screen(admin):
    assert [admin.get(p).status_code for p in READS] == [200] * 6
    body = admin.get("/overview").json()
    assert body["kill_switch"]["state"] == "UNKNOWN" and body["neon"]["tier"] == "HARD_STOP" and body["eac"]["stale"]


def test_missing_settings_stop_the_start(env):
    for name in ("NEON_DSN", "CONTROL_TENANT_ID", "CONTROL_API_LOCKOUT_KEY"):
        with pytest.raises(RepositoryNotConfiguredError):
            create_control_app({k: v for k, v in env.items() if k != name})


def test_kill_switch_reaches_the_eac(conns, system, env, eac):
    from api.auth import AuthConfig
    from api.control_plane import create_app
    auth = AuthConfig.from_env(env)
    prefixes = {r: d.hex()[:12] for r, d in auth.digests.items()}
    app = create_app(build_control_services(conns, "tenant-a", prefixes, eac), auth)
    r = client(app, env).post("/kill-switch", json={"engaged": True, "reason": "drill"})
    assert (r.status_code, r.json()["sync"]) == (200, "PUSHED") and eac.state.kill_switch is True


def test_all_writes_and_replays(admin, env, db, eac, system, conns):
    job, key = unknown_send(db, eac)
    system.record_provider_check(job, key, "SENT")
    ticket = system.open_ticket("tenant-a", "CONSENT_CONFLICT", "acct-1", "act-1")
    assert admin.post("/kill-switch", json={"engaged": True, "reason": "drill"}).json()["sync"] == "PENDING_RETRY"
    assert admin.post("/channels/mail/pause", json={"action": "PAUSE", "reason": "spike"}).json()["paused"] is True
    assert admin.post("/channels/fax/pause", json={"action": "PAUSE", "reason": "spike"}).status_code == 404
    body = {"action": "CONFIRM", "idempotency_key": key}
    one, two = (admin.post(f"/reconciliation/{job}/resolve", json=body) for _ in range(2))
    assert one.status_code == two.status_code == 200 and (one.json()["replayed"], two.json()["replayed"]) == (False, True)
    token = admin.post(f"/approvals/{ticket}/action", json={"action": "REQUEST_TOKEN"}).json()["review_token"]
    bad = admin.post(f"/approvals/{ticket}/action", json={"action": "APPROVE", "review_token": "w" * 43})
    good = admin.post(f"/approvals/{ticket}/action", json={"action": "APPROVE", "review_token": token})
    assert (bad.status_code, good.status_code, good.json()["state"]) == (403, 200, "APPROVED")
    start = {"channel": "mail", "account_ref": "acct-9", "owner_authorized": True}
    first, again = (admin.post("/onboarding/start", json=start) for _ in range(2))
    assert first.status_code == 202 and first.json() == again.json()
    assert [admin.get(p).status_code for p in READS] == [200] * 6
    with conns.tenant("tenant-a") as conn:
        report = verify_chain(conn, "tenant-a")
    assert report.ok and report.checked == 6
    stored = scalar(db, "SELECT string_agg(row_to_json(a)::text, '') FROM admin_audit_log a")
    assert not any(env[n] in stored for n in env if n.startswith("CONTROL_API_TOKEN")) and token not in stored


def test_unproven_resolve_is_409_and_other_tenant_404(admin, db, eac):
    job, key = unknown_send(db, eac)
    other, other_key = unknown_send(db, eac, 2, "mail-b2", "acct-2")
    r = admin.post(f"/reconciliation/{job}/resolve", json={"action": "SAFE_ABORT", "idempotency_key": key})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "PROVIDER_CHECK_REQUIRED")
    r = admin.post(f"/reconciliation/{other}/resolve", json={"action": "CONFIRM", "idempotency_key": other_key})
    assert r.status_code == 404


def test_long_lists_are_joined_from_pages(admin, db, eac):
    job, _ = unknown_send(db, eac)
    execute(db, "INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction) "
                "SELECT %s, 'HOLD', 'TEST', 'US' FROM generate_series(1, 130)", job)
    rows = admin.get("/reconciliation?limit=120").json()["policy_decisions"]
    assert len(rows) == len({r["decision_id"] for r in rows}) == 120
    assert len(admin.get("/reconciliation?limit=7").json()["policy_decisions"]) == 7


def test_roles_and_contact_data(conns, system, env, db):
    app = create_control_app(env)
    auditor, operator = client(app, env, "AUDITOR"), client(app, env, "OPERATOR")
    body = {"engaged": True, "reason": "drill"}
    assert [c.post("/kill-switch", json=body).status_code for c in (auditor, operator)] == [403, 403]
    r = client(app, env).post("/kill-switch", json={"engaged": True, "reason": "for person@mail.test"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "REASON_HAS_CONTACT_DATA")
    assert scalar(db, "SELECT count(*) FROM transactional_outbox") == 0


def test_brute_force_gets_429(conns, system, env):
    c = TestClient(create_control_app(env), base_url="http://api.test" + BASE)
    codes = [c.get("/overview", headers={"Authorization": f"Bearer guess-{i}"}) for i in range(12)]
    assert [r.status_code for r in codes] == [401] * 10 + [429] * 2
    assert re.fullmatch(r"\d+", codes[-1].headers["retry-after"])


def test_database_down_is_503(system, env):
    c = client(create_control_app(env | {"NEON_DSN": "postgresql" + "://postgres@127.0.0.1:1/x"}), env)
    r = c.get("/overview")
    assert r.status_code == 503 and "127.0.0.1" not in r.text
