from __future__ import annotations

import hmac
import secrets

import pytest

from core_os.hitl import InvalidReviewToken, ReviewTokenIssuer
from core_os.hitl.tokens import TOKEN_TTL_S


def test_ttl_is_ten_minutes(issuer):
    assert TOKEN_TTL_S == 600 and issuer.ttl_s == 600


def test_issue_and_redeem_once(issuer):
    token = issuer.issue("hitl_a")
    assert len(token) >= 40 and issuer.has_pending("hitl_a")
    issuer.redeem("hitl_a", token)
    assert not issuer.has_pending("hitl_a")


def test_single_use_burn(issuer):
    token = issuer.issue("hitl_a")
    issuer.redeem("hitl_a", token)
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_a", token)


def test_wrong_token_rejected_and_real_one_still_works(issuer):
    token = issuer.issue("hitl_a")
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_a", token[:-1] + ("A" if token[-1] != "A" else "B"))
    issuer.redeem("hitl_a", token)


@pytest.mark.parametrize("bad", ["", None, 12345])
def test_missing_or_non_string_token(issuer, bad):
    issuer.issue("hitl_a")
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_a", bad)


def test_token_is_bound_to_its_ticket(issuer):
    token = issuer.issue("hitl_a")
    issuer.issue("hitl_b")
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_b", token)


def test_expiry_boundary_and_burn_on_expiry(issuer, fake_clock):
    fresh = issuer.issue("hitl_a")
    fake_clock.advance(599.999)
    issuer.redeem("hitl_a", fresh)
    stale = issuer.issue("hitl_b")
    fake_clock.advance(600)
    with pytest.raises(InvalidReviewToken, match="expired"):
        issuer.redeem("hitl_b", stale)
    assert not issuer.has_pending("hitl_b")
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_b", stale)


def test_reissue_replaces_old_token(issuer):
    old = issuer.issue("hitl_a")
    new = issuer.issue("hitl_a")
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_a", old)
    issuer.redeem("hitl_a", new)


def test_revoke(issuer):
    token = issuer.issue("hitl_a")
    assert issuer.revoke("hitl_a") is True and issuer.revoke("hitl_a") is False
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_a", token)


def test_plain_token_never_stored(issuer):
    token = issuer.issue("hitl_a")
    stored = repr(issuer._pending) + repr(vars(issuer))
    assert token not in stored


def test_verify_uses_constant_time_compare(issuer, monkeypatch):
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append((len(a), len(b)))
        return real(a, b)

    monkeypatch.setattr("core_os.hitl.tokens.hmac.compare_digest", spy)
    token = issuer.issue("hitl_a")
    issuer.redeem("hitl_a", token)
    with pytest.raises(InvalidReviewToken):
        issuer.redeem("hitl_unknown", token)  # nothing pending: still a full-length compare
    assert calls == [(32, 32), (32, 32)]


@pytest.mark.parametrize("secret", [b"", b"short", "x" * 64, secrets.token_bytes(31)])
def test_secret_must_be_32_random_bytes(secret):
    with pytest.raises(ValueError):
        ReviewTokenIssuer(secret)


def test_ttl_must_be_positive():
    with pytest.raises(ValueError):
        ReviewTokenIssuer(secrets.token_bytes(32), ttl_s=0)
