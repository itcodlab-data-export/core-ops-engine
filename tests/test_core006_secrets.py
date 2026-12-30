"""CORE-006: zero-cost HKDF scoped secret broker."""
import base64
import io
import logging
import os

import pytest

from core_os import secret_broker as sb
from core_os.errors import SecretBrokerError


def _k() -> str:
    return base64.b64encode(os.urandom(32)).decode()


@pytest.fixture()
def env():
    return {"ROOT_MASTER_KEY_V1": _k(), "ROOT_MASTER_KEY_V2": _k(), "BACKUP_MASTER_KEY": _k()}


def test_keyring_from_env_and_current_version(env):
    ring = sb.KeyRing.from_env(env)
    assert ring.current_version == 2
    assert "REDACTED" in repr(ring) and env["ROOT_MASTER_KEY_V1"] not in repr(ring)


@pytest.mark.parametrize("bad", ["not-base64!!", base64.b64encode(b"short").decode()])
def test_bad_root_key_refused(bad):
    with pytest.raises(SecretBrokerError):
        sb.KeyRing.from_env({"ROOT_MASTER_KEY_V1": bad})


def test_no_root_key_refused():
    with pytest.raises(SecretBrokerError):
        sb.KeyRing.from_env({"DATABASE_URL": "x"})


def test_hkdf_scopes_are_isolated(env):
    ring = sb.KeyRing.from_env(env)
    k1 = ring.derive("mail-b1", "acct-1", 1)
    assert k1 == ring.derive("mail-b1", "acct-1", 1)  # deterministic
    others = {ring.derive("mail-b1", "acct-2", 1), ring.derive("social-b1", "acct-1", 1),
              ring.derive("mail-b1", "acct-1", 2)}
    assert k1 not in others and len(others) == 3


def test_aead_roundtrip_and_scope_binding(env):
    ring = sb.KeyRing.from_env(env)
    env_ = sb.encrypt(ring, "mail-b1", "acct-1", b"smtp-app-password")
    assert sb.envelope_version(env_) == 2
    assert sb.decrypt(ring, "mail-b1", "acct-1", env_) == b"smtp-app-password"
    with pytest.raises(SecretBrokerError):
        sb.decrypt(ring, "mail-b1", "acct-2", env_)  # wrong account
    v, nonce, ct = env_.split(".")
    tampered = f"{v}.{nonce}.{ct[:-4]}AAAA"
    with pytest.raises(SecretBrokerError):
        sb.decrypt(ring, "mail-b1", "acct-1", tampered)
    with pytest.raises(SecretBrokerError):
        sb.decrypt(ring, "mail-b1", "acct-1", "garbage")


def test_key_version_rotation(env):
    old_ring = sb.KeyRing.from_env({"ROOT_MASTER_KEY_V1": env["ROOT_MASTER_KEY_V1"]})
    sealed_v1 = sb.encrypt(old_ring, "b", "a", b"token-1")
    ring = sb.KeyRing.from_env(env)
    rotated = sb.rotate(ring, "b", "a", sealed_v1)
    assert sb.envelope_version(rotated) == 2 and sb.decrypt(ring, "b", "a", rotated) == b"token-1"
    v2_only = sb.KeyRing.from_env({"ROOT_MASTER_KEY_V2": env["ROOT_MASTER_KEY_V2"]})
    with pytest.raises(SecretBrokerError):
        sb.decrypt(v2_only, "b", "a", sealed_v1)  # old version unloaded -> cannot read


def test_one_time_short_ttl_lease(env):
    now = [1000.0]
    broker = sb.SecretBroker(sb.KeyRing.from_env(env), clock=lambda: now[0])
    sealed = broker.seal("b", "a", "api-key-value-123")
    token = broker.issue_lease("b", "a", sealed, ttl_s=30)
    assert broker.redeem(token) == "api-key-value-123"
    with pytest.raises(SecretBrokerError, match="already used"):
        broker.redeem(token)
    t2 = broker.issue_lease("b", "a", sealed, ttl_s=30)
    now[0] += 31
    with pytest.raises(SecretBrokerError, match="expired"):
        broker.redeem(t2)
    with pytest.raises(SecretBrokerError):
        broker.issue_lease("b", "a", sealed, ttl_s=3600)
    with pytest.raises(SecretBrokerError):
        broker.issue_lease("b", "other", sealed)


def test_backup_key_is_independent(env):
    ring = sb.KeyRing.from_env(env)
    backup = sb.BackupCipher.from_env(ring, env)
    blob = backup.seal(b"dump-bytes", "2026-12-30")
    assert backup.open(blob, "2026-12-30") == b"dump-bytes"
    with pytest.raises(SecretBrokerError):
        backup.open(blob, "other-label")
    with pytest.raises(SecretBrokerError, match="differ"):
        sb.BackupCipher.from_env(ring, {**env, "BACKUP_MASTER_KEY": env["ROOT_MASTER_KEY_V1"]})
    with pytest.raises(SecretBrokerError):
        sb.BackupCipher.from_env(ring, {})


def test_logs_never_carry_plaintext_secrets(env):
    broker = sb.SecretBroker(sb.KeyRing.from_env(env))
    secret = "sk-live-PLAINTEXT-zz91"
    sealed = broker.seal("b", "a", secret)
    token = broker.issue_lease("b", "a", sealed)
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(sb.RedactingFilter())
    log = logging.getLogger("core_os.test.redact")
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    try:
        log.info("redeeming %s for %s", token, secret)
        log.info("root %s", env["ROOT_MASTER_KEY_V1"])
        log.info("dsn " + "postgresql" + ":" + "//user:" + "hunter2pass" + "@db.example/neondb and Bearer abcdefghijklmnopqrstu")
        log.warning("value=%s", broker.redeem(token))
    finally:
        log.removeHandler(handler)
    out = stream.getvalue()
    for leaked in (secret, token, env["ROOT_MASTER_KEY_V1"], "hunter2pass", "abcdefghijklmnopqrstu"):
        assert leaked not in out
    assert out.count("[REDACTED]") >= 5
    assert secret not in repr(broker)


def test_root_key_never_in_schema():
    import pathlib
    sql = (pathlib.Path(__file__).resolve().parent.parent / "migrations" / "001_core_os_schema.sql").read_text()
    assert "master_key" not in sql.lower() and "root_key" not in sql.lower()
