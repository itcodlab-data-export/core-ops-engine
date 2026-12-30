"""Scoped HKDF broker: key checks, cross-tenant / cross-account AAD isolation, tamper rejection."""
from __future__ import annotations

import base64
import os

import pytest

from core_os.secrets_broker import HKDFBroker, RootKeys, Scope, SecretsBrokerError, key_is_weak

from .helpers import b64key

ROOT, BACKUP = "ROOT_MASTER_KEY", "BACKUP_MASTER_KEY"
A = Scope("tenant-a", "mail", "acct-1")


def broker(**extra) -> HKDFBroker:
    return HKDFBroker(RootKeys.from_env({ROOT: b64key(), **extra}))


def test_round_trip_and_envelope_shape():
    b = broker()
    env = b.encrypt(A, b"refresh-token-value")
    assert env.startswith("sb2.v1.") and b"refresh-token-value" not in env.encode()
    assert b.decrypt(A, env) == b"refresh-token-value"
    assert b.encrypt(A, b"x") != b.encrypt(A, b"x")  # fresh nonce every time


@pytest.mark.parametrize("other", [Scope("tenant-b", "mail", "acct-1"), Scope("tenant-a", "social", "acct-1"),
                                   Scope("tenant-a", "mail", "acct-2")])
def test_ciphertext_never_opens_under_another_scope(other):
    b = broker()
    env = b.encrypt(A, b"secret")
    with pytest.raises(SecretsBrokerError, match="authentication failed"):
        b.decrypt(other, env)


def test_subkeys_differ_per_scope_and_version():
    keys = RootKeys.from_env({ROOT: b64key(), "ROOT_MASTER_KEY_V2": b64key()})
    subs = {keys.subkey(s, v) for s in (A, Scope("tenant-b", "mail", "acct-1")) for v in (1, 2)}
    assert len(subs) == 4


def test_tampered_envelope_rejected():
    b = broker()
    tag, ver, nonce, ct = b.encrypt(A, b"secret").split(".")
    raw = bytearray(base64.urlsafe_b64decode(ct))
    raw[0] ^= 1
    flipped = ".".join([tag, ver, nonce, base64.urlsafe_b64encode(bytes(raw)).decode()])
    with pytest.raises(SecretsBrokerError):
        b.decrypt(A, flipped)
    with pytest.raises(SecretsBrokerError):  # pretending a different key_version breaks the AAD/key
        b2 = HKDFBroker(RootKeys.from_env({ROOT: b64key(), "ROOT_MASTER_KEY_V2": b64key()}))
        e = b2.encrypt(A, b"s", version=1)
        b2.decrypt(A, e.replace(".v1.", ".v2.", 1))


@pytest.mark.parametrize("env", ["garbage", "sb1.v1.a.b", "sb2.x1.a.b", "sb2.v1.only", None])
def test_malformed_envelopes_rejected(env):
    with pytest.raises(SecretsBrokerError):
        broker().decrypt(A, env)


def test_missing_root_key_fails_closed():
    for env in ({}, {ROOT: ""}, {"ROOT_MASTER_KEY_V2": b64key()}):
        with pytest.raises(SecretsBrokerError, match="not configured"):
            RootKeys.from_env(env)


@pytest.mark.parametrize("raw", [b"\x00" * 32, b"ab" * 16, bytes(range(8)) * 4, os.urandom(16) * 2, os.urandom(31)])
def test_weak_root_keys_refused(raw):
    assert key_is_weak(raw)
    with pytest.raises(SecretsBrokerError, match="strong random"):
        RootKeys.from_env({ROOT: base64.b64encode(raw).decode()})


def test_non_base64_root_key_refused():
    with pytest.raises(SecretsBrokerError, match="base64"):
        RootKeys.from_env({ROOT: "not base64 !!"})


def test_root_key_equal_to_backup_refused():
    same = b64key()
    with pytest.raises(SecretsBrokerError, match="must differ"):
        RootKeys.from_env({ROOT: same, BACKUP: same})
    v2 = b64key()
    with pytest.raises(SecretsBrokerError, match="must differ"):
        RootKeys.from_env({ROOT: b64key(), "ROOT_MASTER_KEY_V2": v2, BACKUP: v2})
    assert RootKeys.from_env({ROOT: b64key(), BACKUP: b64key()}).versions == [1]


def test_duplicate_root_versions_refused():
    k = b64key()
    with pytest.raises(SecretsBrokerError, match="all differ"):
        RootKeys.from_env({ROOT: k, "ROOT_MASTER_KEY_V2": k})


def test_unloaded_version_refused():
    with pytest.raises(SecretsBrokerError, match="not loaded"):
        broker().encrypt(A, b"x", version=7)


@pytest.mark.parametrize("bad", [("", "mail", "a"), ("t|x", "mail", "a"), ("t", "mail", "a" * 129),
                                 ("t", "m a", "a"), ("t", "mail", None)])
def test_bad_scope_parts_refused(bad):
    with pytest.raises(SecretsBrokerError, match="bad scope"):
        Scope(*bad)


def test_reprs_never_show_key_material():
    raw = os.urandom(32)
    keys = RootKeys.from_env({ROOT: base64.b64encode(raw).decode()})
    text = repr(keys) + repr(HKDFBroker(keys))
    assert raw.hex() not in text and base64.b64encode(raw).decode() not in text and "[REDACTED]" in text
