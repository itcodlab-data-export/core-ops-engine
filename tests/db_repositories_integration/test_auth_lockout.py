"""Scoped Postgres login lockout: attacker A never locks out operator B; spoofed X-Forwarded-For is ignored."""
from __future__ import annotations

import asyncio

import pytest

from core_os.db_repositories.api_bridge import create_control_app
from core_os.tenant_guard.auth_lockout import AuthLockoutMiddleware, LockoutPolicy, PgLockoutStore, trusted_peer

OPERATOR = "test-operator-" + "x" * 32
KEY = b"test-lockout-" + b"k" * 32


def env(db, **extra):
    return {"NEON_DSN": db._dsn, "CONTROL_TENANT_ID": "tenant-a", "CONTROL_API_TOKEN": "test-admin-" + "x" * 32,
            "CONTROL_API_TOKEN_OPERATOR": OPERATOR, "CONTROL_API_LOCKOUT_KEY": KEY.decode(), **extra}


def call(app, token, peer="198.51.100.7", xff=None, path="/api/v1/control/overview"):
    headers = [(b"authorization", f"Bearer {token}".encode())] + ([(b"x-forwarded-for", xff.encode())] if xff else [])
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": headers,
             "client": (peer, 5000), "server": ("api.test", 80)}
    out = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            out.append(message["status"])
    asyncio.run(app(scope, receive, send))
    return out[0]


@pytest.fixture()
def app(conns, system, db):
    return create_control_app(env(db, CONTROL_API_TRUSTED_PROXIES="203.0.113.1"))


def rows(db):
    with db.session() as conn:
        return conn.execute("SELECT bucket_kind, bucket_key, failures, locked_until IS NOT NULL AS locked "
                            "FROM auth_lockout_buckets ORDER BY bucket_kind").fetchall()


def test_100_failed_logins_from_attacker_a_never_lock_out_operator_b_on_the_same_address(app, db):
    statuses = [call(app, f"attacker-guess-{i:03d}" + "z" * 24) for i in range(100)]
    assert statuses[:10] == [401] * 10 and set(statuses[10:]) == {429}  # A is stopped after 10
    assert call(app, OPERATOR) == 200                                     # B, same address: still in
    assert call(app, OPERATOR, peer="198.51.100.8") == 200


def test_repeating_one_bad_token_locks_only_that_fingerprint_and_its_peer(app, db):
    assert [call(app, "same-bad-token" + "y" * 30, peer="198.51.100.20") for _ in range(11)][-1] == 429
    assert call(app, "other-bad-token" + "y" * 30, peer="198.51.100.21") == 401  # another peer, another token
    assert call(app, OPERATOR, peer="198.51.100.20") == 200


def test_buckets_hold_hmac_digests_only(app, db):
    call(app, "leaky-token" + "q" * 30, peer="198.51.100.30")
    stored = rows(db)
    assert {r["bucket_kind"] for r in stored} == {"operator", "peer"}
    assert all(len(r["bucket_key"]) == 64 for r in stored)
    assert "leaky-token" not in str(stored) and "198.51.100.30" not in str(stored)


def test_spoofed_forwarded_for_is_ignored_unless_the_peer_is_a_trusted_proxy():
    trusted = frozenset({"203.0.113.1"})
    untrusted = {"client": ("198.51.100.7", 1), "headers": [(b"x-forwarded-for", b"192.0.2.99")]}
    assert trusted_peer(untrusted, trusted) == "198.51.100.7"
    via_proxy = {"client": ("203.0.113.1", 1), "headers": [(b"x-forwarded-for", b"192.0.2.5, 192.0.2.99")]}
    assert trusted_peer(via_proxy, trusted) == "192.0.2.99"
    assert trusted_peer({"client": ("203.0.113.1", 1), "headers": [(b"x-forwarded-for", b"not-an-ip")]}, trusted) == "203.0.113.1"


def test_an_attacker_cannot_rotate_spoofed_forwarded_for_to_escape(app, db):
    statuses = [call(app, f"rotate-{i:03d}" + "w" * 30, peer="198.51.100.40", xff=f"192.0.2.{i % 250}")
                for i in range(20)]
    assert statuses[10:] == [429] * 10


def test_database_down_fails_closed_for_bad_tokens(conns):
    class Down:
        def __call__(self):
            raise OSError("database unavailable")

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
    mw = AuthLockoutMiddleware(inner, store=PgLockoutStore(Down()), tenant_id="tenant-a", key=KEY,
                               is_valid_token=lambda t: t == OPERATOR)
    assert call(mw, "bad" * 12) == 503
    assert call(mw, OPERATOR) == 200  # a valid token never needs the lockout state


@pytest.mark.parametrize("key", [b"", b"short", "not-bytes" * 8])
def test_weak_lockout_key_is_refused(key):
    with pytest.raises(ValueError):
        AuthLockoutMiddleware(lambda *a: None, store=None, tenant_id="tenant-a", key=key, is_valid_token=bool)


def test_policy_is_positive():
    with pytest.raises(ValueError):
        LockoutPolicy(0, 300)
