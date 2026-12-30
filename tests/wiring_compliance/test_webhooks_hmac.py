from __future__ import annotations

import hashlib
import hmac

import pytest

from core_os.errors import InboundRejected
from core_os.webhooks.hmac_signer import (H_NONCE, H_SIG, H_TS, InMemoryNonceStore, InvalidSignatureError,
                                          ReplayAttackError, sign, signature, verify)

SECRET = bytes([7]) * 32
OTHER = bytes([8]) * 32
NOW = 1_800_000_000
NONCE = "nonce_0123456789abcdef"
BODY = b'{"event":"lead.synced","id":"evt_1"}'


def _headers(body=BODY, ts=NOW, nonce=NONCE, secret=SECRET):
    return sign(secret, body, timestamp=ts, nonce=nonce).as_dict()


def test_sign_verify_roundtrip_and_known_vector():
    h = _headers()
    expected = "v1=" + hmac.new(SECRET, f"v1:{NOW}:{NONCE}:".encode() + BODY, hashlib.sha256).hexdigest()
    assert h[H_SIG] == expected == signature(SECRET, NOW, NONCE, BODY)
    got = verify(SECRET, BODY, h, now_s=NOW, nonces=InMemoryNonceStore())
    assert got.timestamp == NOW and got.nonce == NONCE


def test_header_names_are_case_insensitive():
    h = {k.upper(): v for k, v in _headers().items()}
    verify(SECRET, BODY, h, now_s=NOW, nonces=InMemoryNonceStore())


@pytest.mark.parametrize("body", [BODY + b" ", BODY.replace(b"evt_1", b"evt_2"), b"", BODY[:-1]])
def test_tampered_body_rejected(body):
    with pytest.raises(InvalidSignatureError):
        verify(SECRET, body, _headers(), now_s=NOW, nonces=InMemoryNonceStore())


def test_wrong_secret_rejected():
    with pytest.raises(InvalidSignatureError):
        verify(OTHER, BODY, _headers(), now_s=NOW, nonces=InMemoryNonceStore())


@pytest.mark.parametrize("field,value", [(H_TS, str(NOW + 1)), (H_NONCE, "nonce_fedcba9876543210")])
def test_tampered_signed_headers_rejected(field, value):
    h = _headers()
    h[field] = value
    with pytest.raises(InvalidSignatureError):
        verify(SECRET, BODY, h, now_s=NOW, nonces=InMemoryNonceStore())


@pytest.mark.parametrize("delta", [301, -301, 3600, -86400])
def test_stale_or_future_timestamp_rejected(delta):
    with pytest.raises(ReplayAttackError):
        verify(SECRET, BODY, _headers(ts=NOW), now_s=NOW + delta, nonces=InMemoryNonceStore())


@pytest.mark.parametrize("delta", [0, 300, -300, 299])
def test_timestamp_inside_skew_accepted(delta):
    verify(SECRET, BODY, _headers(ts=NOW), now_s=NOW + delta, nonces=InMemoryNonceStore())


def test_duplicate_nonce_replay_rejected():
    store = InMemoryNonceStore()
    verify(SECRET, BODY, _headers(), now_s=NOW, nonces=store)
    with pytest.raises(ReplayAttackError):
        verify(SECRET, BODY, _headers(), now_s=NOW + 1, nonces=store)
    other = b'{"event":"other"}'
    with pytest.raises(ReplayAttackError):  # same nonce, different (validly signed) body
        verify(SECRET, other, _headers(body=other), now_s=NOW + 2, nonces=store)


def test_forged_request_cannot_burn_a_real_nonce():
    store = InMemoryNonceStore()
    forged = _headers(secret=OTHER)
    with pytest.raises(InvalidSignatureError):
        verify(SECRET, BODY, forged, now_s=NOW, nonces=store)
    verify(SECRET, BODY, _headers(), now_s=NOW, nonces=store)


@pytest.mark.parametrize("mutate", [
    lambda h: h.pop(H_TS), lambda h: h.pop(H_NONCE), lambda h: h.pop(H_SIG),
    lambda h: h.update({H_TS: "abc"}), lambda h: h.update({H_TS: "-5"}), lambda h: h.update({H_TS: "9" * 13}),
    lambda h: h.update({H_NONCE: "short"}), lambda h: h.update({H_NONCE: "bad nonce with spaces!!"}),
    lambda h: h.update({H_SIG: "v1=xyz"}), lambda h: h.update({H_SIG: "v0=" + "a" * 64}),
    lambda h: h.update({H_SIG: h[H_SIG].upper()}),
])
def test_malformed_headers_rejected(mutate):
    h = _headers()
    mutate(h)
    with pytest.raises(InvalidSignatureError):
        verify(SECRET, BODY, h, now_s=NOW, nonces=InMemoryNonceStore())


@pytest.mark.parametrize("secret", [b"", b"short", bytes(31), "not-bytes" * 8])
def test_weak_secret_refused(secret):
    with pytest.raises(InvalidSignatureError):
        sign(secret, BODY, timestamp=NOW, nonce=NONCE)


def test_bad_nonce_refused_at_signing():
    with pytest.raises(InvalidSignatureError):
        sign(SECRET, BODY, timestamp=NOW, nonce="tiny")


def test_nonce_store_expires_old_entries():
    store = InMemoryNonceStore()
    assert store.add_if_absent("n" * 16, expires_at_s=100, now_s=0)
    assert not store.add_if_absent("n" * 16, expires_at_s=200, now_s=99)
    assert store.add_if_absent("n" * 16, expires_at_s=300, now_s=100)


def test_errors_are_inbound_rejections():
    assert issubclass(InvalidSignatureError, InboundRejected)
    assert issubclass(ReplayAttackError, InboundRejected)
