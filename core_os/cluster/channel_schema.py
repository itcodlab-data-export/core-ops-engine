"""CORE-020 Part A: the 3-YAML channel contract (policy.yaml, connector.yaml, onboarding.yaml).

Strict: unknown keys, wrong types, values outside the allow-lists or a limit above the pinned
safety ceiling fail validation. Each problem is a sanitized string (file:path: rule), never a value.
"""
from __future__ import annotations

import re
from typing import Any, Callable

from .. import compliance, safety_guard

CONTRACT_VERSION = 1
FILES = ("policy.yaml", "connector.yaml", "onboarding.yaml")
LANES = ("mail", "social")
ACTIONS = {
    "mail": {"send_owned_mailbox", "read_inbound_replies", "process_unsubscribe"},
    "social": {"publish_owned_post", "read_owned_insights", "reply_inbound_comment", "read_inbound_messages"},
}
PROVIDERS = {"google_workspace", "zoho_admin", "meta_graph_api", "x_api_v2", "linkedin_marketing_api", "template"}
AUTH_MODES = {"official_oauth2", "admin_api"}
FULL_PIPELINE = ("INIT", "DNS_DELIVERABILITY_CHECK", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT",
                 "WARMUP_14D_ENROLLED")
SOCIAL_PIPELINE = ("INIT", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT")
# Never accepted anywhere in a contract, as a key or a string value (scope decision, 2026-12-30).
FORBIDDEN_WORDS = re.compile(r"(?i)proxy|fingerprint|captcha|stealth|spoof|user_agent|antidetect|anti_detect|"
                             r"residential|account_farm|cold_dm|unsolicited|mass_follow|auto_follow|auto_like|"
                             r"scrape|bulk_connect|headless|selenium|playwright")
_NAME = re.compile(r"^_?[a-z][a-z0-9_]{1,40}$")
_ENV = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_SCOPE = re.compile(r"^[a-z][a-z0-9_.:]{1,63}$")

Spec = dict[str, tuple[type, Callable[[Any, dict], str | None] | None]]


def _one_of(allowed) -> Callable[[Any, dict], str | None]:
    return lambda v, _doc: None if v in allowed else "value not allowed"


def _all_match(pattern: re.Pattern, minimum: int = 1) -> Callable[[Any, dict], str | None]:
    def check(v: list, _doc: dict) -> str | None:
        if len(v) < minimum or len(set(v)) != len(v):
            return "list empty or has duplicates"
        return None if all(isinstance(x, str) and pattern.match(x) for x in v) else "item not allowed"
    return check


def _must(expected) -> Callable[[Any, dict], str | None]:
    return lambda v, _doc: None if v == expected else f"must be {expected}"


def _actions(v: list, doc: dict) -> str | None:
    allowed = ACTIONS.get(doc.get("lane"), set())
    if not v or len(set(v)) != len(v):
        return "list empty or has duplicates"
    return None if all(a in allowed for a in v) else "action not allowed for lane"


def _limits(v: dict, doc: dict) -> str | None:
    lane = doc.get("lane")
    if set(v) != {"hourly", "daily", "weekly"} or lane not in LANES:
        return "limits need exactly hourly, daily, weekly"
    for k, n in v.items():
        if type(n) is not int or not 0 <= n <= safety_guard.CEILINGS[f"{lane}_{k}"]:
            return f"limits.{k} outside 0..pinned ceiling"
    return None if v["hourly"] <= v["daily"] <= v["weekly"] else "limits must rise hourly <= daily <= weekly"


def _pipeline(v: list, doc: dict) -> str | None:
    return None if tuple(v) in (FULL_PIPELINE, SOCIAL_PIPELINE) else "pipeline is not a supported state order"


COMMON: Spec = {"contract_version": (int, _must(CONTRACT_VERSION)), "channel": (str, None)}
SCHEMAS: dict[str, Spec] = {
    "policy.yaml": {**COMMON, "lane": (str, _one_of(LANES)), "enabled": (bool, None),
                    "official_api_only": (bool, _must(True)), "requires_hitl": (bool, _must(True)),
                    "allowed_actions": (list, _actions), "limits": (dict, _limits),
                    "jurisdictions": (list, lambda v, d: None if v and set(v) <= compliance.SUPPORTED
                                      else "jurisdiction not supported")},
    "connector.yaml": {**COMMON, "auth_mode": (str, _one_of(AUTH_MODES)),
                       "providers": (list, lambda v, d: None if v and set(v) <= PROVIDERS else "provider not allowed"),
                       "api_base_env": (str, lambda v, d: None if _ENV.match(v) else "must be an env var name"),
                       "secret_refs": (list, _all_match(_ENV)), "scopes": (list, _all_match(_SCOPE)),
                       "timeout_s": (int, lambda v, d: None if 1 <= v <= 60 else "timeout_s outside 1..60"),
                       "browser_automation": (bool, _must(False))},
    "onboarding.yaml": {**COMMON, "pipeline": (list, _pipeline), "approval": (str, _one_of({"human_owner"})),
                        "warmup_profile": (str, _one_of({"shield_ramp_14d", "none"}))},
}


def _forbidden(node: Any, path: str, out: list[str], file: str) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if FORBIDDEN_WORDS.search(k):
                out.append(f"{file}:{path}{k}: forbidden capability")
            _forbidden(v, f"{path}{k}.", out, file)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _forbidden(v, f"{path}[{i}].", out, file)
    elif isinstance(node, str) and FORBIDDEN_WORDS.search(node):
        out.append(f"{file}:{path.rstrip('.')}: forbidden capability")


def validate(file: str, doc: dict, channel: str) -> list[str]:
    """Return every problem in one parsed contract file (empty list = valid)."""
    spec, problems = SCHEMAS[file], []
    _forbidden(doc, "", problems, file)
    for key in sorted(set(doc) - set(spec)):
        problems.append(f"{file}:{key}: unknown key")
    for key, (kind, check) in spec.items():
        if key not in doc:
            problems.append(f"{file}:{key}: missing")
        elif type(doc[key]) is not kind:
            problems.append(f"{file}:{key}: wrong type, want {kind.__name__}")
        elif check and (err := check(doc[key], doc)):
            problems.append(f"{file}:{key}: {err}")
    if doc.get("channel") != channel or not _NAME.match(channel):
        problems.append(f"{file}:channel: must equal the directory name")
    return problems


def cross_check(policy: dict, connector: dict, onboarding: dict) -> list[str]:
    """Rules that span files: the pipeline must fit the lane and the providers."""
    lane, pipe = policy.get("lane"), tuple(onboarding.get("pipeline") or ())
    if lane == "mail" and pipe != FULL_PIPELINE:
        return ["onboarding.yaml:pipeline: mail lane needs the full pipeline"]
    if lane == "social" and pipe != SOCIAL_PIPELINE:
        return ["onboarding.yaml:pipeline: social lane needs the social pipeline"]
    if (onboarding.get("warmup_profile") == "shield_ramp_14d") != (lane == "mail"):
        return ["onboarding.yaml:warmup_profile: shield_ramp_14d is for the mail lane only"]
    return []
