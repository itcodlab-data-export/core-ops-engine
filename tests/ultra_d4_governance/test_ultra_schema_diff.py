"""Wave 1: 3-YAML schema diff, TTL / quota bounds and cross-channel leaks."""
from __future__ import annotations

import copy

import pytest

from core_os.channel_governance.schema_diff import diff_all, diff_bundle

from .helpers_ultra import DROP, SOCIAL, all_bundles, bundle, mutate, real_domain

ALL = ("email",) + SOCIAL


@pytest.mark.parametrize("ch", ALL)
def test_shipped_shape_is_clean(ch):
    r = diff_bundle(ch, bundle(ch))
    assert r.ok, r.findings()


def test_all_bundles_clean():
    assert all(r.ok for r in diff_all(all_bundles()).values())


@pytest.mark.parametrize("file,key", [
    ("policy.yaml", "lane"), ("policy.yaml", "limits"), ("policy.yaml", "enabled"), ("policy.yaml", "jurisdictions"),
    ("connector.yaml", "timeout_s"), ("connector.yaml", "secret_refs"), ("connector.yaml", "browser_automation"),
    ("onboarding.yaml", "pipeline"), ("onboarding.yaml", "approval"), ("onboarding.yaml", "warmup_profile"),
])
def test_missing_key(file, key):
    r = diff_bundle("email", mutate("email", file, **{key: DROP}))
    assert r.missing == (f"{file}:{key}: missing",)


@pytest.mark.parametrize("file", ["policy.yaml", "connector.yaml", "onboarding.yaml"])
def test_extra_key(file):
    r = diff_bundle("email", mutate("email", file, retry_forever=True))
    assert f"{file}:retry_forever: unknown key" in r.extra and not r.ok


@pytest.mark.parametrize("file", ["policy.yaml", "connector.yaml", "onboarding.yaml"])
def test_missing_file(file):
    b = bundle("email")
    b.pop(file)
    assert diff_bundle("email", b).missing == (f"{file}: missing file",)


def test_extra_file_and_non_mapping():
    b = bundle("email")
    b["secrets.yaml"] = {}
    b["policy.yaml"] = ["not", "a", "mapping"]
    r = diff_bundle("email", b)
    assert "secrets.yaml: unknown file" in r.extra and "policy.yaml: not a mapping" in r.invalid


@pytest.mark.parametrize("key,value", [("enabled", 1), ("contract_version", True), ("limits", [10, 40, 200]),
                                       ("lane", None), ("jurisdictions", "US")])
def test_wrong_types_policy(key, value):
    r = diff_bundle("email", mutate("email", "policy.yaml", **{key: value}))
    assert f"policy.yaml:{key}: wrong type" in " ".join(r.invalid)


@pytest.mark.parametrize("timeout", [0, -1, 61, 3600])
def test_ttl_out_of_bounds(timeout):
    r = diff_bundle("email", mutate("email", "connector.yaml", timeout_s=timeout))
    assert r.invalid == ("connector.yaml:timeout_s: value outside the allowed set or bounds",)


@pytest.mark.parametrize("timeout", [1, 30, 60])
def test_ttl_in_bounds(timeout):
    assert diff_bundle("email", mutate("email", "connector.yaml", timeout_s=timeout)).ok


def test_bool_ttl_rejected():
    r = diff_bundle("email", mutate("email", "connector.yaml", timeout_s=True))
    assert "wrong type" in r.invalid[0]


@pytest.mark.parametrize("ch,limits,needle", [
    ("email", {"hourly": 11, "daily": 40, "weekly": 200}, "limits.hourly outside"),
    ("email", {"hourly": 10, "daily": 41, "weekly": 200}, "limits.daily outside"),
    ("email", {"hourly": 10, "daily": 40, "weekly": 201}, "limits.weekly outside"),
    ("email", {"hourly": -1, "daily": 40, "weekly": 200}, "limits.hourly outside"),
    ("email", {"hourly": 9, "daily": 5, "weekly": 200}, "must rise"),
    ("email", {"hourly": 1, "daily": 2}, "exactly hourly"),
    ("email", {"hourly": 1, "daily": 2, "weekly": 3, "monthly": 9}, "exactly hourly"),
    ("email", {"hourly": True, "daily": 2, "weekly": 3}, "limits.hourly outside"),
    ("meta_official_api", {"hourly": 4, "daily": 10, "weekly": 50}, "limits.hourly outside"),
    ("x_official_api", {"hourly": 3, "daily": 16, "weekly": 50}, "limits.daily outside"),
    ("linkedin_official_api", {"hourly": 3, "daily": 15, "weekly": 101}, "limits.weekly outside"),
])
def test_quota_bounds(ch, limits, needle):
    r = diff_bundle(ch, mutate(ch, "policy.yaml", limits=limits))
    assert any(needle in f for f in r.invalid), r.invalid


@pytest.mark.parametrize("ch,file,key,value", [
    ("email", "policy.yaml", "lane", "social"),
    ("meta_official_api", "policy.yaml", "lane", "mail"),
    ("email", "policy.yaml", "official_api_only", False),
    ("email", "policy.yaml", "requires_hitl", False),
    ("email", "policy.yaml", "allowed_actions", ["publish_owned_post"]),
    ("email", "policy.yaml", "allowed_actions", []),
    ("email", "policy.yaml", "allowed_actions", ["send_owned_mailbox", "send_owned_mailbox"]),
    ("email", "policy.yaml", "jurisdictions", ["US", "XX"]),
    ("email", "connector.yaml", "auth_mode", "password"),
    ("meta_official_api", "connector.yaml", "auth_mode", "admin_api"),
    ("email", "connector.yaml", "providers", ["meta_graph_api"]),
    ("x_official_api", "connector.yaml", "providers", ["meta_graph_api"]),
    ("email", "connector.yaml", "api_base_env", "lowercase_name"),
    ("email", "connector.yaml", "secret_refs", ["NOT A NAME"]),
    ("email", "connector.yaml", "scopes", ["Mail.Send"]),
    ("email", "connector.yaml", "browser_automation", True),
    ("email", "onboarding.yaml", "pipeline", ["INIT", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT"]),
    ("meta_official_api", "onboarding.yaml", "pipeline", ["INIT", "SECRET_BROKER_VAULT"]),
    ("email", "onboarding.yaml", "approval", "auto"),
    ("email", "onboarding.yaml", "warmup_profile", "none"),
    ("x_official_api", "onboarding.yaml", "warmup_profile", "shield_ramp_14d"),
    ("email", "onboarding.yaml", "contract_version", 2),
    ("email", "onboarding.yaml", "channel", "x_official_api"),
])
def test_value_rules(ch, file, key, value):
    r = diff_bundle(ch, mutate(ch, file, **{key: value}))
    assert any(f.startswith(f"{file}:{key}:") for f in r.invalid), r.findings()


@pytest.mark.parametrize("bad", ["sms", "meta", "", "_plugin_template"])
def test_unknown_channel(bad):
    r = diff_bundle(bad, bundle("email"))
    assert r.invalid == ("channel: unknown",) and r.channel == "unknown"


@pytest.mark.parametrize("ch", SOCIAL)
def test_cold_email_domain_leak_into_social(ch):
    r = diff_bundle(ch, mutate(ch, "connector.yaml", scopes=["mail.send"]))
    assert "connector.yaml:scopes[0]: cross-channel leak" in r.leaks


@pytest.mark.parametrize("ch", SOCIAL)
def test_reserved_domain_in_social_is_still_a_leak(ch):
    r = diff_bundle(ch, mutate(ch, "connector.yaml", api_base_env="CHANNEL_API", scopes=["send.example.com"]))
    assert any("cross-channel leak" in f for f in r.leaks)


@pytest.mark.parametrize("ch", SOCIAL)
def test_mail_provider_leak_into_social(ch):
    r = diff_bundle(ch, mutate(ch, "connector.yaml", providers=["google_workspace"]))
    assert any("cross-channel leak" in f for f in r.leaks)


def test_social_leak_into_mail():
    r = diff_bundle("email", mutate("email", "connector.yaml", scopes=["tweet.write"]))
    assert any("cross-channel leak" in f for f in r.leaks)


def test_real_domain_in_mail_is_a_hygiene_leak():
    b = mutate("email", "policy.yaml", jurisdictions=["US", real_domain()])
    assert any("non-reserved domain" in f for f in diff_bundle("email", b).leaks)


@pytest.mark.parametrize("word", ["proxy_pool", "fingerprint_mask", "captcha_solver", "stealth_mode",
                                  "headless_login", "auto_follow", "scrape_profiles"])
def test_forbidden_capability(word):
    r = diff_bundle("email", mutate("email", "connector.yaml", scopes=[word]))
    assert any("forbidden capability" in f for f in r.leaks)


def test_forbidden_capability_as_key():
    r = diff_bundle("email", mutate("email", "connector.yaml", rotating_proxy=False))
    assert any("forbidden capability" in f for f in r.leaks) and r.extra


def test_findings_never_carry_values():
    secret_like = "token=" + "Z" * 32
    b = mutate("email", "connector.yaml", scopes=[secret_like], api_base_env=real_domain())
    text = " ".join(diff_bundle("email", b).findings())
    assert "Z" * 10 not in text and real_domain() not in text


def test_domain_reuse_across_channels():
    bundles = copy.deepcopy(all_bundles())
    bundles["email"]["policy.yaml"]["jurisdictions"] = ["US", "send.example.com"]
    bundles["x_official_api"]["policy.yaml"]["jurisdictions"] = ["US", "send.example.com"]
    reports = diff_all(bundles)
    for ch in ("email", "x_official_api"):
        assert "bundle: domain reused across channels" in reports[ch].leaks
    assert reports["meta_official_api"].ok


def test_diff_all_non_mapping_bundle():
    reports = diff_all({"email": ["broken"]})
    assert not reports["email"].ok


def test_diff_does_not_mutate_input():
    b = all_bundles()
    snap = copy.deepcopy(b)
    diff_all(b)
    assert b == snap
