"""Wave 1: fail-closed channel enablement matrix."""
from __future__ import annotations

import dataclasses

import pytest

from core_os.channel_governance import catalog
from core_os.channel_governance.matrix_guard import ALLOW, BLOCK, FROZEN, MAX_SIGNOFF_TTL_MS, MatrixGuard, SignOff

from .helpers_ultra import DAY, HOUR, NOW, SOCIAL, all_bundles, signoff


def test_default_matrix_email_only():
    assert MatrixGuard().snapshot(NOW) == {"email": ALLOW, "linkedin_official_api": FROZEN,
                                           "meta_official_api": FROZEN, "x_official_api": FROZEN}


@pytest.mark.parametrize("ch", SOCIAL)
def test_social_frozen_without_signoff(ch):
    d = MatrixGuard().decide(ch, NOW)
    assert d.state == FROZEN and d.reason == "awaiting owner sign-off" and not d.allowed


@pytest.mark.parametrize("alias,full", [("meta", "meta_official_api"), ("x", "x_official_api"),
                                        ("linkedin", "linkedin_official_api"), ("EMAIL", "email"),
                                        (" Meta ", "meta_official_api")])
def test_aliases_resolve(alias, full):
    assert MatrixGuard().decide(alias, NOW).channel == full


@pytest.mark.parametrize("bad", ["sms", "", "whatsapp", None, 7, "meta_unofficial", "_plugin_template"])
def test_unknown_channel_blocks(bad):
    d = MatrixGuard().decide(bad, NOW)
    assert d.state == BLOCK and d.channel == "unknown"


def test_social_cannot_be_enabled_by_config():
    with pytest.raises(ValueError):
        MatrixGuard(enabled=frozenset({"email", "meta_official_api"}))


def test_email_can_be_disabled():
    assert MatrixGuard(enabled=frozenset()).decide("email", NOW).state == FROZEN


@pytest.mark.parametrize("ch", SOCIAL)
def test_valid_signoff_lifts_freeze(ch):
    g = MatrixGuard()
    d = g.grant(signoff(ch), NOW)
    assert d.state == ALLOW and "shield still decides" in d.reason


def test_action_scope_enforced():
    g = MatrixGuard()
    g.grant(signoff(actions=("read_owned_insights",)), NOW)
    assert g.decide("meta", NOW, "read_owned_insights").state == ALLOW
    assert g.decide("meta", NOW, "publish_owned_post").state == FROZEN


@pytest.mark.parametrize("action", ["send_owned_mailbox", "mass_message", "delete_account"])
def test_action_outside_lane_blocks(action):
    g = MatrixGuard()
    g.grant(signoff(), NOW)
    assert g.decide("meta", NOW, action).state == BLOCK


def test_mail_action_check():
    assert MatrixGuard().decide("email", NOW, "send_owned_mailbox").state == ALLOW
    assert MatrixGuard().decide("email", NOW, "publish_owned_post").state == BLOCK


def test_signoff_expiry_refreezes():
    g = MatrixGuard()
    g.grant(signoff(expires=NOW + HOUR), NOW)
    assert g.decide("meta", NOW + HOUR - 1).state == ALLOW
    d = g.decide("meta", NOW + HOUR)
    assert d.state == FROZEN and d.reason == "sign-off expired"


@pytest.mark.parametrize("kw,reason", [
    ({"approver": "agent"}, "approver"),
    ({"ticket": "ops-1"}, "ticket"),
    ({"ticket": "OPS101"}, "ticket"),
    ({"issued": NOW + HOUR}, "not yet valid"),
    ({"expires": NOW - 1}, "expired"),
    ({"expires": NOW - HOUR}, "lifetime"),
    ({"issued": NOW - 2 * HOUR, "expires": NOW - 2 * HOUR + MAX_SIGNOFF_TTL_MS + 1}, "lifetime"),
    ({"actions": ()}, "actions"),
    ({"actions": ("send_owned_mailbox",)}, "actions"),
    ({"channel": "tiktok"}, "unknown channel"),
    ({"channel": "meta"}, "unknown channel"),
])
def test_bad_signoff_rejected(kw, reason):
    g = MatrixGuard()
    d = g.grant(signoff(**kw), NOW)
    assert d.state == FROZEN and reason in d.reason
    assert g.decide("meta", NOW).state == FROZEN


def test_duplicate_actions_rejected():
    so = SignOff("meta_official_api", "human_owner", "OPS-1", NOW - 1, NOW + DAY,
                 ("publish_owned_post", "publish_owned_post"))
    so = dataclasses.replace(so, seal=so.sealed().seal)
    assert "actions" in so.problem(NOW)


@pytest.mark.parametrize("field,value", [("ticket", "OPS-999"), ("expires_at_ms", NOW + 2 * DAY),
                                         ("actions", ("publish_owned_post", "read_owned_insights")),
                                         ("channel", "x_official_api"), ("issued_at_ms", NOW - 2 * HOUR)])
def test_tampered_signoff_seal_mismatch(field, value):
    tampered = dataclasses.replace(signoff(), **{field: value})
    assert tampered.problem(NOW) == "sign-off seal mismatch"


def test_unsealed_signoff_rejected():
    so = SignOff("meta_official_api", "human_owner", "OPS-1", NOW - 1, NOW + DAY, ("publish_owned_post",))
    assert so.problem(NOW) == "sign-off seal mismatch"


def test_bool_times_rejected():
    so = dataclasses.replace(signoff(), issued_at_ms=True)
    assert so.problem(NOW) == "sign-off times malformed"


def test_signoff_for_mail_lane_refused():
    g = MatrixGuard(enabled=frozenset())
    d = g.grant(signoff("email", actions=("send_owned_mailbox",)), NOW)
    assert d.state == FROZEN and g.decide("email", NOW).state == FROZEN


def test_freeze_beats_signoff_and_is_sticky():
    g = MatrixGuard()
    g.grant(signoff(), NOW)
    g.freeze("meta", "contract mismatch")
    assert g.decide("meta", NOW).state == FROZEN
    g.grant(signoff(), NOW)
    d = g.decide("meta", NOW)
    assert d.state == FROZEN and d.reason == "contract mismatch"


def test_freeze_email():
    g = MatrixGuard()
    g.freeze("email", "dns failed")
    assert g.decide("email", NOW).state == FROZEN


@pytest.mark.parametrize("reason", ["Has Caps", "x" * 80, "leak user@example.com", "", 5])
def test_freeze_reason_sanitized(reason):
    g = MatrixGuard()
    g.freeze("email", reason)
    assert g.decide("email", NOW).reason == "frozen"


def test_freeze_unknown_raises():
    with pytest.raises(ValueError):
        MatrixGuard().freeze("sms")


def test_revoke():
    g = MatrixGuard()
    g.grant(signoff(), NOW)
    g.revoke("meta")
    assert g.decide("meta", NOW).state == FROZEN
    g.revoke("sms")  # unknown revoke is a no-op


def test_digest_deterministic_and_tracks_state():
    a, b = MatrixGuard(), MatrixGuard()
    assert a.digest(NOW) == b.digest(NOW) and len(a.digest(NOW)) == 64
    b.grant(signoff(), NOW)
    assert a.digest(NOW) != b.digest(NOW)


def test_audit_shipped_policies_clean():
    pols = {ch: b["policy.yaml"] for ch, b in all_bundles().items()}
    assert MatrixGuard().audit_policies(pols, NOW) == []


@pytest.mark.parametrize("ch", SOCIAL)
def test_audit_flags_enabled_social(ch):
    pol = dict(all_bundles()[ch]["policy.yaml"], enabled=True)
    out = MatrixGuard().audit_policies({ch: pol}, NOW)
    assert out == [f"policy.yaml:{ch}:enabled: true without matrix authorization"]


def test_audit_enabled_social_with_signoff_ok():
    g = MatrixGuard()
    g.grant(signoff(), NOW)
    pol = dict(all_bundles()["meta_official_api"]["policy.yaml"], enabled=True)
    assert g.audit_policies({"meta_official_api": pol}, NOW) == []


@pytest.mark.parametrize("policies,needle", [
    ({"sms": {"channel": "sms", "enabled": False}}, "unknown channel"),
    ({"email": ["not", "a", "mapping"]}, "bad document"),
    ({"email": {"channel": "email", "enabled": "yes"}}, "wrong type"),
    ({"email": {"channel": "email", "enabled": 1}}, "wrong type"),
    ({"email": {"channel": "x_official_api", "enabled": True}}, "does not match"),
])
def test_audit_bad_documents(policies, needle):
    out = MatrixGuard().audit_policies(policies, NOW)
    assert out and needle in out[0]


def test_catalog_is_read_only():
    with pytest.raises(TypeError):
        catalog.CHANNELS["sms"] = "mail"
    assert catalog.DEFAULT_ENABLED == frozenset({"email"})
