"""One-time grants (burn + expiry), key_version rotation, redaction in logs and errors."""
from __future__ import annotations

import io
import logging

import pytest

from core_os.secrets_broker import (GrantIssuer, HKDFBroker, RedactedLogger, RootKeys, Scope, SecretsBrokerError,
                                    redact, register_secret, rotate_batch, rotate_envelope, safe_errors, still_using)

from .helpers import b64key

ROOT = "ROOT_MASTER_KEY"
A = Scope("tenant-a", "mail", "acct-1")
B = Scope("tenant-b", "mail", "acct-1")


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


@pytest.fixture()
def b():
    return HKDFBroker(RootKeys.from_env({ROOT: b64key()}))


def test_grant_is_single_use(b):
    issuer = GrantIssuer(b, clock=Clock())
    token = issuer.issue(A, b.encrypt(A, b"oauth-refresh-123"))
    assert token.startswith("grant_") and issuer.redeem(token) == "oauth-refresh-123"
    with pytest.raises(SecretsBrokerError, match="already used"):
        issuer.redeem(token)


def test_grant_expires(b):
    clock = Clock()
    issuer = GrantIssuer(b, clock=clock)
    token = issuer.issue(A, b.encrypt(A, b"v"), ttl_s=30)
    clock.t = 30.0
    with pytest.raises(SecretsBrokerError, match="expired"):
        issuer.redeem(token)
    with pytest.raises(SecretsBrokerError, match="already used"):  # burned even though it expired
        issuer.redeem(token)


def test_purge_expired_and_ttl_bounds(b):
    clock = Clock()
    issuer = GrantIssuer(b, clock=clock)
    issuer.issue(A, b.encrypt(A, b"v"), ttl_s=10)
    keep = issuer.issue(A, b.encrypt(A, b"w"), ttl_s=100)
    clock.t = 50.0
    assert issuer.purge_expired() == 1 and issuer.redeem(keep) == "w"
    for ttl in (0, 301):
        with pytest.raises(SecretsBrokerError):
            issuer.issue(A, b.encrypt(A, b"v"), ttl_s=ttl)


def test_grant_for_wrong_scope_refused_up_front(b):
    with pytest.raises(SecretsBrokerError):
        GrantIssuer(b).issue(B, b.encrypt(A, b"v"))


def test_grant_store_holds_no_usable_token(b):
    issuer = GrantIssuer(b, clock=Clock())
    token = issuer.issue(A, b.encrypt(A, b"v"))
    assert token not in repr(issuer) and all(token not in k for k in issuer._grants)
    with pytest.raises(SecretsBrokerError):
        issuer.redeem(None)


def test_rotation_round_trip_zero_downtime():
    k1 = b64key()
    old = HKDFBroker(RootKeys.from_env({ROOT: k1}))
    items = [(f"item-{i}", A if i % 2 else B, old.encrypt(A if i % 2 else B, f"s{i}".encode())) for i in range(5)]
    new = HKDFBroker(RootKeys.from_env({ROOT: k1, "ROOT_MASTER_KEY_V2": b64key()}))
    assert all(new.decrypt(s, e) == f"s{i}".encode() for i, (_, s, e) in enumerate(items))  # old still opens
    report = rotate_batch(new, items + [("bad", A, "sb2.v1.x.y")], batch_size=2)
    assert report.rotated == tuple(f"item-{i}" for i in range(5)) and report.failed == ("bad",)
    rotated = [(iid, s, report.new_envelopes[iid]) for iid, s, _ in items]
    assert all(e.startswith("sb2.v2.") for _, _, e in rotated)
    assert all(new.decrypt(s, e) == f"s{i}".encode() for i, (_, s, e) in enumerate(rotated))
    assert still_using([(i, e) for i, _, e in items], 1) == [i for i, _, _ in items]
    assert still_using([(i, e) for i, _, e in rotated], 1) == []
    again = rotate_batch(new, rotated)
    assert again.rotated == () and len(again.already_current) == 5


def test_rotate_envelope_keeps_scope_binding():
    k1 = b64key()
    keys = RootKeys.from_env({ROOT: k1, "ROOT_MASTER_KEY_V2": b64key()})
    br = HKDFBroker(keys)
    env = rotate_envelope(br, A, br.encrypt(A, b"x", version=1))
    with pytest.raises(SecretsBrokerError):
        br.decrypt(B, env)


def test_batch_size_bounds(b):
    for n in (0, 1001):
        with pytest.raises(SecretsBrokerError):
            rotate_batch(b, [], batch_size=n)


def test_redacted_logger_and_safe_errors_hide_secrets(b):
    issuer = GrantIssuer(b, clock=Clock())
    token = issuer.issue(A, b.encrypt(A, b"plain-secret-value"))
    plain = issuer.redeem(issuer.issue(A, b.encrypt(A, b"plain-secret-value")))
    stream = io.StringIO()
    base = logging.getLogger("test.d1mega.redact")
    handler = logging.StreamHandler(stream)
    base.addHandler(handler)
    base.propagate = False
    try:
        log = RedactedLogger(base)
        log.warning("token=%s value=%s", token, plain)
        log.warning(f"inline {plain}")
    finally:
        base.removeHandler(handler)
    out = stream.getvalue()
    assert token not in out and plain not in out and out.count("[REDACTED]") == 3
    with pytest.raises(SecretsBrokerError) as exc:
        with safe_errors("refresh"):
            raise RuntimeError(f"provider rejected {plain}")
    assert plain not in str(exc.value) and exc.value.__cause__ is None and exc.value.__suppress_context__


def test_short_values_are_not_registered():
    register_secret("abc")
    assert redact("abc abc") == "abc abc"
