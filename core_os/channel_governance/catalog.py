"""The channel catalog D4-ULTRA governs. Data only; mirrors the D4 3-YAML contract keys."""
from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

MAIL, SOCIAL = "mail", "social"
CONTRACT_VERSION = 1
FILES = ("policy.yaml", "connector.yaml", "onboarding.yaml")

# channel -> lane. Anything not listed here is unknown and BLOCKs.
CHANNELS: Mapping[str, str] = MappingProxyType({
    "email": MAIL,
    "meta_official_api": SOCIAL,
    "x_official_api": SOCIAL,
    "linkedin_official_api": SOCIAL,
})
ALIASES: Mapping[str, str] = MappingProxyType({"meta": "meta_official_api", "x": "x_official_api",
                                               "linkedin": "linkedin_official_api"})
# Only email is on by default; every social channel is frozen until an explicit owner sign-off.
DEFAULT_ENABLED = frozenset({"email"})

PROVIDERS: Mapping[str, frozenset] = MappingProxyType({
    "email": frozenset({"google_workspace", "zoho_admin"}),
    "meta_official_api": frozenset({"meta_graph_api"}),
    "x_official_api": frozenset({"x_api_v2"}),
    "linkedin_official_api": frozenset({"linkedin_marketing_api"}),
})
ACTIONS: Mapping[str, frozenset] = MappingProxyType({
    MAIL: frozenset({"send_owned_mailbox", "read_inbound_replies", "process_unsubscribe"}),
    SOCIAL: frozenset({"publish_owned_post", "read_owned_insights", "reply_inbound_comment",
                       "read_inbound_messages"}),
})
FULL_PIPELINE = ("INIT", "DNS_DELIVERABILITY_CHECK", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT",
                 "WARMUP_14D_ENROLLED")
SOCIAL_PIPELINE = ("INIT", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT")
PIPELINES: Mapping[str, tuple] = MappingProxyType({MAIL: FULL_PIPELINE, SOCIAL: SOCIAL_PIPELINE})
WARMUP_PROFILES: Mapping[str, str] = MappingProxyType({MAIL: "shield_ramp_14d", SOCIAL: "none"})
TIMEOUT_BOUNDS = (1, 60)

# file -> key -> exact Python type. bool is never accepted where int is wanted.
KEYS: Mapping[str, Mapping[str, type]] = MappingProxyType({
    "policy.yaml": MappingProxyType({
        "contract_version": int, "channel": str, "lane": str, "enabled": bool, "official_api_only": bool,
        "requires_hitl": bool, "allowed_actions": list, "limits": dict, "jurisdictions": list}),
    "connector.yaml": MappingProxyType({
        "contract_version": int, "channel": str, "auth_mode": str, "providers": list, "api_base_env": str,
        "secret_refs": list, "scopes": list, "timeout_s": int, "browser_automation": bool}),
    "onboarding.yaml": MappingProxyType({
        "contract_version": int, "channel": str, "pipeline": list, "approval": str, "warmup_profile": str}),
})
LIMIT_KEYS = ("hourly", "daily", "weekly")


def canonical(name: object) -> str | None:
    """Resolve a channel name or short alias; None for anything unknown (fail closed)."""
    if not isinstance(name, str):
        return None
    name = ALIASES.get(name.strip().lower(), name.strip().lower())
    return name if name in CHANNELS else None
