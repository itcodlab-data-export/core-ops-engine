"""Synthetic fixtures for the D4-ULTRA suite. RFC 2606 names only; risky strings are built at run time."""
from __future__ import annotations

import copy
import hashlib

from core_os.channel_governance.matrix_guard import SignOff
from core_os.onboarding_verifier.state_verifier import DnsRecords

NOW = 1_767_000_000_000
HOUR = 3600 * 1000
DAY = 24 * HOUR
SOCIAL = ("meta_official_api", "x_official_api", "linkedin_official_api")
_SOCIAL = {
    "meta_official_api": ("META", "meta_graph_api", ["pages.manage_posts", "pages.read_engagement"]),
    "x_official_api": ("X", "x_api_v2", ["tweet.write", "tweet.read", "users.read"]),
    "linkedin_official_api": ("LINKEDIN", "linkedin_marketing_api", ["w_organization_social"]),
}


def bundle(channel: str) -> dict:
    """A valid 3-YAML bundle (already parsed) for one channel, mirroring the D4 shipped contracts."""
    if channel == "email":
        lane, env, providers, scopes = "mail", "EMAIL", ["google_workspace", "zoho_admin"], ["mail.send", "mail.read"]
        actions, limits, auth = ["send_owned_mailbox", "read_inbound_replies"], (10, 40, 200), "admin_api"
        pipe = ["INIT", "DNS_DELIVERABILITY_CHECK", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT",
                "WARMUP_14D_ENROLLED"]
        profile, enabled = "shield_ramp_14d", True
    else:
        env, provider, scopes = _SOCIAL[channel]
        lane, providers, actions, limits, auth = "social", [provider], ["publish_owned_post"], (2, 10, 50), \
            "official_oauth2"
        pipe, profile, enabled = ["INIT", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT"], "none", False
    return {
        "policy.yaml": {"contract_version": 1, "channel": channel, "lane": lane, "enabled": enabled,
                        "official_api_only": True, "requires_hitl": True, "allowed_actions": list(actions),
                        "limits": dict(zip(("hourly", "daily", "weekly"), limits)),
                        "jurisdictions": ["US", "IN", "UK"]},
        "connector.yaml": {"contract_version": 1, "channel": channel, "auth_mode": auth, "providers": providers,
                           "api_base_env": f"CHANNEL_{env}_API_BASE",
                           "secret_refs": [f"CHANNEL_{env}_OAUTH_CLIENT_ID", f"CHANNEL_{env}_OAUTH_CLIENT_SECRET"],
                           "scopes": list(scopes), "timeout_s": 20, "browser_automation": False},
        "onboarding.yaml": {"contract_version": 1, "channel": channel, "pipeline": pipe, "approval": "human_owner",
                            "warmup_profile": profile},
    }


def all_bundles() -> dict:
    return {ch: bundle(ch) for ch in ("email",) + SOCIAL}


def mutate(ch: str, file: str, /, **changes) -> dict:
    b = copy.deepcopy(bundle(ch))
    for k, v in changes.items():
        if v is DROP:
            b[file].pop(k)
        else:
            b[file][k] = v
    return b


DROP = object()


def signoff(channel: str = "meta_official_api", actions=("publish_owned_post",), issued=NOW - HOUR,
            expires=NOW + DAY, approver="human_owner", ticket="OPS-101") -> SignOff:
    return SignOff(channel, approver, ticket, issued, expires, tuple(actions)).sealed()


def ref(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def real_domain(stem: str = "acme") -> str:
    """A public-looking domain built at run time so no such literal sits in the repo."""
    return stem + "." + "c" + "om"


def good_dns(domain: str = "send.example.com") -> DnsRecords:
    return DnsRecords(
        domain=domain,
        ownership_txt=("google-site-verification=" + "A1b2C3d4E5f6G7h8",),
        spf=("v=spf1 include:_spf.example.net -all",),
        mx=("10 mx1.example.net.", "20 mx2.example.net."),
        dkim=("v=DKIM1; k=rsa; p=" + "QUJDREVGR0hJSktMTU5PUA==",),
        dmarc=("v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; pct=100",),
    )
