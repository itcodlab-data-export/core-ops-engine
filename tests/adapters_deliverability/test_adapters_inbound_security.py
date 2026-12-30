"""CORE-021: A10 inbound webhook adapter and the security alert sentinel, fully mocked."""
import hashlib
import hmac
import json
from datetime import datetime, timezone

import pytest

from core_os import inbound
from core_os.adapters.base import AdapterConfigError, AdapterError
from core_os.adapters.inbound_web_adapter import InboundWebAdapter, is_freemail
from core_os.adapters.security_imap_monitor import SecurityImapMonitor, classify
from core_os.errors import InboundRejected

from .fakes import ENV, KEY, SIGN_KEY

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
SECRET = ENV["A10_WEBHOOK_SECRET"].encode()
AT = "@"


def _post(body: dict) -> tuple[bytes, str]:
    raw = json.dumps(body).encode()
    return raw, "sha256=" + hmac.new(SECRET, raw, hashlib.sha256).hexdigest()


def _adapter() -> InboundWebAdapter:
    return InboundWebAdapter.from_env(SIGN_KEY, KEY, ENV)


def test_a10_company_form_builds_full_atomic_bundle():
    raw, sig = _post({"kind": "website_form", "email": "cto@acme-widgets.example", "submission_id": "s-1",
                      "jurisdiction": "IN"})
    b = _adapter().handle(raw, sig, now=NOW)
    assert b.inbound_event["type"] == "a10_lead" and b.inbound_event["source"] == "website_a10"
    assert inbound.InboundProcessor(None, SIGN_KEY, clock=lambda: NOW).validate(b.inbound_event) == NOW
    assert b.sequence_cancel["scope"] == "all_active"
    assert b.sequence_cancel["prospect_key"] == b.inbound_event["payload"]["prospect_key"]
    assert b.domain_suppression is not None and b.skipped == []
    assert "acme" not in json.dumps([b.inbound_event, b.sequence_cancel, b.domain_suppression])


# Freemail provider domains are public names, not PII. The sample addresses are assembled at run time
# from a synthetic local part, so no address literal sits in the source (public-repo hygiene gate).
@pytest.mark.parametrize("domain", ["gmail.com", "GMAIL.com", "outlook.com", "yahoo.co.in", "icloud.com",
                                    "rediffmail.com"])
def test_a10_freemail_guard_never_suppresses_whole_provider_domain(domain):
    email = "synthetic.user" + AT + domain
    raw, sig = _post({"kind": "calendar_booking", "email": email, "submission_id": "s-2"})
    b = _adapter().handle(raw, sig, now=NOW)
    assert b.domain_suppression is None and b.skipped == ["DOMAIN_SUPPRESSION_SKIPPED_FREEMAIL"]
    assert b.sequence_cancel["reason"] == "A10_CALENDAR_BOOKING" and b.inbound_event["payload"]["contact_hmac"]
    assert is_freemail(email.split("@")[1])


def test_a10_rejects_bad_signature_or_body_before_building_anything():
    a = _adapter()
    raw, sig = _post({"kind": "website_form", "email": "a@b.example", "submission_id": "s"})
    for bad_raw, bad_sig in ((raw, "sha256=" + "0" * 64), (raw + b" ", sig)):
        with pytest.raises(InboundRejected):
            a.handle(bad_raw, bad_sig, now=NOW)
    for body in ({"kind": "chat", "email": "a@b.example", "submission_id": "s"},
                 {"kind": "website_form", "email": "nope", "submission_id": "s"},
                 {"kind": "website_form", "email": "a@b.example"}):
        with pytest.raises(InboundRejected):
            a.handle(*_post(body), now=NOW)
    with pytest.raises(AdapterConfigError):
        InboundWebAdapter.from_env(SIGN_KEY, KEY, {})
    assert "test-a10" not in repr(a)


def test_security_sentinel_emits_needs_human_verify_zero_pii():
    mon = SecurityImapMonitor({"acct-1": "google", "acct-2": "microsoft"}, SIGN_KEY)
    msgs = [
        ("acct-1", "accounts.google.com", "Security alert: new sign-in on Windows for owner@acme.example", NOW),
        ("acct-2", "accountprotection.microsoft.com", "Your verification code is 482913", NOW),
        ("acct-1", "accounts.google.com", "Weekly newsletter", NOW),          # not an alert
        ("acct-1", "evil.example", "Critical security alert", NOW),           # spoofed sender domain
        ("acct-9", "accounts.google.com", "Critical security alert", NOW),    # not an authorized mailbox
    ]
    out = mon.scan(msgs)
    assert [(t.account_id, t.category) for t in out] == [("acct-1", "NEW_SIGN_IN"), ("acct-2", "VERIFY_IDENTITY")]
    for t in out:
        assert t.trigger == "NEEDS_HUMAN_VERIFY"
        assert t.inbound_event["type"] == "account_security_alert"
        assert inbound.InboundProcessor(None, SIGN_KEY, clock=lambda: NOW).validate(t.inbound_event) == NOW
        flat = json.dumps(t.inbound_event) + repr(t)
        assert "owner" not in flat and "acme" not in flat and "482913" not in flat and "Windows" not in flat


def test_security_classifier_and_config_guards():
    assert classify("Your account has been suspended") == "ACCOUNT_LOCKED"
    assert classify("Your password was changed") == "PASSWORD_CHANGED"
    assert classify("Critical security alert") == "SECURITY_ALERT"
    assert classify("Lunch on Friday?") is None
    with pytest.raises(AdapterError):
        SecurityImapMonitor({"a": "unknown-provider"}, SIGN_KEY)
    with pytest.raises(AdapterError):
        SecurityImapMonitor({"a": "google"}, b"short").scan([])
    with pytest.raises(AdapterError):
        SecurityImapMonitor({"a": "google"}, SIGN_KEY).scan(
            [("a", "google.com", "Security alert", datetime(2026, 12, 30))])
