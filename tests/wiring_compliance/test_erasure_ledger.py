from __future__ import annotations

import base64
from dataclasses import FrozenInstanceError, asdict

import pytest

from core_os.compliance.erasure_ledger import ErasureError, ErasureLedger, assert_no_raw, load_key, normalize

KEY = bytes([11]) * 32
EMAIL = "Priya.Example@Example.Test"
NOW = 1_800_000_000


@pytest.fixture()
def ledger():
    return ErasureLedger(KEY)


@pytest.mark.parametrize("env", [{}, {"ERASURE_HMAC_KEY": ""}, {"ERASURE_HMAC_KEY": "  "},
                                 {"ERASURE_HMAC_KEY": "@@not-base64@@"},
                                 {"ERASURE_HMAC_KEY": base64.b64encode(bytes(16)).decode()}])
def test_missing_or_weak_key_fails_closed(env):
    with pytest.raises(ErasureError):
        ErasureLedger.from_env(env)


@pytest.mark.parametrize("key", [b"", bytes(31), "x" * 40])
def test_constructor_refuses_weak_key(key):
    with pytest.raises(ErasureError):
        ErasureLedger(key)


def test_from_env_and_load_key():
    env = {"ERASURE_HMAC_KEY": base64.b64encode(KEY).decode()}
    assert load_key(env) == KEY
    assert ErasureLedger.from_env(env).subject_hash(EMAIL, "email") == ErasureLedger(KEY).subject_hash(EMAIL, "email")


def test_erase_issues_non_pii_receipt(ledger):
    r = ledger.erase(EMAIL, "email", request_ref="req_42", now_s=NOW)
    assert r.status == "ERASED" and r.kind == "email" and r.processed_at_s == NOW
    assert r.subject_hash.startswith("eh1_") and len(r.subject_hash) == 68 and r.receipt_id.startswith("er_")
    blob = str(asdict(r)).lower() + repr(ledger.tombstones()).lower()
    for needle in (EMAIL.lower(), "priya", "example.test", "@"):
        assert needle not in blob
    with pytest.raises(FrozenInstanceError):
        r.status = "RESTORED"  # type: ignore[misc]


def test_tombstones_are_immutable(ledger):
    ledger.erase(EMAIL, "email", request_ref="req_42", now_s=NOW)
    (t,) = ledger.tombstones()
    with pytest.raises(TypeError):
        t["subject_hash"] = "x"  # type: ignore[index]


def test_erasure_is_idempotent_and_normalized(ledger):
    first = ledger.erase(EMAIL, "email", request_ref="req_1", now_s=NOW)
    again = ledger.erase("  priya.example@example.test ", "email", request_ref="req_2", now_s=NOW + 50)
    assert again == first and len(ledger.tombstones()) == 1
    assert ledger.is_erased("PRIYA.EXAMPLE@EXAMPLE.TEST", "email")
    assert not ledger.is_erased("other@example.test", "email")


def test_hash_is_keyed(ledger):
    other = ErasureLedger(bytes([12]) * 32)
    assert ledger.subject_hash(EMAIL, "email") != other.subject_hash(EMAIL, "email")
    assert ledger.subject_hash(EMAIL, "email") == ledger.subject_hash(EMAIL.lower(), "email")


def test_phone_normalization(ledger):
    assert normalize("+91 98765-43210", "phone") == "+91" + "9876543210"
    assert ledger.subject_hash("+91 98765-43210", "phone") == ledger.subject_hash("919876543210", "phone")
    r = ledger.erase("+91 98765 43210", "phone", request_ref="req_p", now_s=NOW)
    assert "9876543210" not in str(asdict(r))


@pytest.mark.parametrize("ident,kind", [("nope", "email"), ("a@b", "email"), ("a@@b.test", "email"),
                                        ("a b@c.test", "email"), ("123", "phone"), ("+1" + "2" * 20, "phone"),
                                        ("x@y.test", "postal"), (None, "email")])
def test_bad_identifiers_refused(ledger, ident, kind):
    with pytest.raises(ErasureError):
        ledger.erase(ident, kind, request_ref="req_1", now_s=NOW)


@pytest.mark.parametrize("ref", ["", "a@b.test", "has space", "x" * 65, None])
def test_request_ref_must_be_non_pii_token(ledger, ref):
    with pytest.raises(ErasureError):
        ledger.erase(EMAIL, "email", request_ref=ref, now_s=NOW)


def test_raw_identifier_can_never_survive(ledger):
    with pytest.raises(ErasureError):
        ledger.erase("+91 98765 43210", "phone", request_ref="919876543210", now_s=NOW)
    assert ledger.tombstones() == ()
    with pytest.raises(ErasureError):
        assert_no_raw({"note": "contact priya.example@example.test"}, EMAIL, "email")
    assert_no_raw({"subject_hash": "eh1_" + "0" * 64}, EMAIL, "email")


def test_repr_hides_key(ledger):
    assert "REDACTED" in repr(ledger) and str(KEY) not in repr(ledger)
