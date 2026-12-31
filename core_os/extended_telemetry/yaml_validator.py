"""Feed 1: are the three YAML files of a channel present, readable and inside the contract?

Any problem freezes the channel. Answers hold the file, a known key name and a fixed code, never a value.
The rules are those of the channel loader (core_os/cluster), which stays the enforcer: pass its check as
`enforcer` and a channel is frozen when either of the two refuses it.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .. import compliance, safety_guard
from .yaml_subset import MAX_BYTES, YamlError, loads

FILES = ("policy.yaml", "connector.yaml", "onboarding.yaml")
MAX_PROBLEMS = 10
FULL = ("INIT", "DNS_DELIVERABILITY_CHECK", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT", "WARMUP_14D_ENROLLED")
SOCIAL = ("INIT", "HITL_OAUTH_APPROVAL", "SECRET_BROKER_VAULT")
ACTIONS = {"mail": {"send_owned_mailbox", "read_inbound_replies", "process_unsubscribe"},
           "social": {"publish_owned_post", "read_owned_insights", "reply_inbound_comment", "read_inbound_messages"}}
PROVIDERS = {"google_workspace", "zoho_admin", "meta_graph_api", "x_api_v2", "linkedin_marketing_api", "template"}
FORBIDDEN = re.compile(r"proxy|fingerprint|captcha|stealth|spoof|user_agent|antidetect|anti_detect|residential|account_farm|"
                       r"cold_dm|unsolicited|mass_follow|auto_follow|auto_like|scrape|bulk_connect|headless|selenium|playwright", re.I)
_NAME, _ENV = re.compile(r"_?[a-z][a-z0-9_]{1,40}"), re.compile(r"[A-Z][A-Z0-9_]{2,63}")
_SCOPE = re.compile(r"[a-z][a-z0-9_.:]{1,63}")
Doc = Mapping[str, Any]


def _lane(d: Doc) -> str | None:
    lane = d.get("lane")
    return lane if isinstance(lane, str) and lane in ACTIONS else None


def _uniq(v: list, ok: Callable[[Any], bool]) -> bool:
    return bool(v) and all(isinstance(x, str) and ok(x) for x in v) and len(set(v)) == len(v)


def _limits(v: dict, d: Doc) -> str | None:
    if set(v) != {"hourly", "daily", "weekly"} or any(type(n) is not int or n < 0 for n in v.values()):
        return "LIMITS_INVALID"
    if _lane(d) is None or any(n > safety_guard.CEILINGS[f"{_lane(d)}_{k}"] for k, n in v.items()):
        return "LIMIT_ABOVE_CEILING"
    return None if v["hourly"] <= v["daily"] <= v["weekly"] else "LIMITS_INVALID"


def _is(test: Callable[[Any, Doc], bool], code: str = "VALUE_NOT_ALLOWED") -> Callable[[Any, Doc], str | None]:
    return lambda v, d: None if test(v, d) else code


_ANY = _is(lambda v, d: True)
_BOTH = {"contract_version": (int, _is(lambda v, d: v == 1)), "channel": (str, _ANY)}
RULES: dict[str, dict[str, tuple[type, Callable[[Any, Doc], str | None]]]] = {
    "policy.yaml": {**_BOTH, "lane": (str, _is(lambda v, d: v in ACTIONS)), "enabled": (bool, _ANY),
                    "official_api_only": (bool, _is(lambda v, d: v)), "requires_hitl": (bool, _is(lambda v, d: v)),
                    "allowed_actions": (list, _is(lambda v, d: _uniq(v, lambda x: x in ACTIONS.get(_lane(d) or "", ())))),
                    "limits": (dict, _limits),
                    "jurisdictions": (list, _is(lambda v, d: _uniq(v, lambda x: x in compliance.SUPPORTED),
                                                "JURISDICTION_UNSUPPORTED"))},
    "connector.yaml": {**_BOTH, "auth_mode": (str, _is(lambda v, d: v in ("official_oauth2", "admin_api"))),
                       "providers": (list, _is(lambda v, d: _uniq(v, lambda x: x in PROVIDERS))),
                       "api_base_env": (str, _is(lambda v, d: bool(_ENV.fullmatch(v)))),
                       "secret_refs": (list, _is(lambda v, d: _uniq(v, lambda x: bool(_ENV.fullmatch(x))))),
                       "scopes": (list, _is(lambda v, d: _uniq(v, lambda x: bool(_SCOPE.fullmatch(x))))),
                       "timeout_s": (int, _is(lambda v, d: 1 <= v <= 60)), "browser_automation": (bool, _is(lambda v, d: not v))},
    "onboarding.yaml": {**_BOTH, "pipeline": (list, _is(lambda v, d: tuple(v) in (FULL, SOCIAL), "PIPELINE_INVALID")),
                        "approval": (str, _is(lambda v, d: v == "human_owner")),
                        "warmup_profile": (str, _is(lambda v, d: v in ("shield_ramp_14d", "none")))},
}


def _problem(file: str, code: str, key: str | None = None) -> dict[str, Any]:
    return {"file": file, "key": key, "code": code}


def _texts(node: Any) -> list[str]:
    if isinstance(node, Mapping):
        return [t for k, v in node.items() for t in (k, *_texts(v))]
    return [t for v in node for t in _texts(v)] if isinstance(node, list) else [node] if isinstance(node, str) else []


def validate_doc(file: str, doc: Doc, channel: str) -> list[dict[str, Any]]:
    out = [_problem(file, "FORBIDDEN_CAPABILITY")] if any(FORBIDDEN.search(t) for t in _texts(doc)) else []
    out += [_problem(file, "UNKNOWN_KEY")] if set(doc) - set(RULES[file]) else []  # the name itself is not repeated
    for key, (kind, rule) in RULES[file].items():
        code = "KEY_MISSING" if key not in doc else "WRONG_TYPE" if type(doc[key]) is not kind else rule(doc[key], doc)
        out += [_problem(file, code, key)] if code else []
    return out + ([] if doc.get("channel") == channel else [_problem(file, "CHANNEL_NAME_MISMATCH", "channel")])


def _load(path: Path) -> tuple[Doc | None, str | None]:
    if path.is_symlink():
        return None, "SYMLINK_REFUSED"
    if not path.is_file():
        return None, "FILE_MISSING"
    try:
        return (None, "FILE_TOO_LARGE") if path.stat().st_size > MAX_BYTES else (loads(path.read_bytes()), None)
    except YamlError:
        return None, "YAML_UNREADABLE"
    except OSError:
        return None, "FILE_UNREADABLE"


def validate_channel(folder: Path, enforcer: Callable[[Path], Sequence[str]] | None = None) -> dict[str, Any]:
    name, docs, problems = folder.name, {}, []
    if not _NAME.fullmatch(name):
        name, problems = "invalid-name", [_problem("channel", "CHANNEL_NAME_INVALID")]
    for file in FILES:
        doc, code = _load(folder / file)
        problems += [_problem(file, code)] if doc is None else validate_doc(file, doc, folder.name)
        docs[file] = doc or {}
    if not problems:
        mail = docs["policy.yaml"]["lane"] == "mail"
        if tuple(docs["onboarding.yaml"]["pipeline"]) != (FULL if mail else SOCIAL):
            problems.append(_problem("onboarding.yaml", "PIPELINE_INVALID", "pipeline"))
        if (docs["onboarding.yaml"]["warmup_profile"] == "shield_ramp_14d") != mail:
            problems.append(_problem("onboarding.yaml", "VALUE_NOT_ALLOWED", "warmup_profile"))
    if not problems and enforcer is not None:
        try:
            problems += [_problem("channel", "REFUSED_BY_LOADER")] if enforcer(folder) else []
        except Exception:  # noqa: BLE001 - an enforcer that cannot answer does not vouch for the channel
            problems.append(_problem("channel", "VALIDATOR_FAILED"))
    return {"channel": name, "status": "INVALID" if problems else "VALID", "frozen": bool(problems),
            "problems": problems[:MAX_PROBLEMS]}


def build(root: Path, enforcer: Callable[[Path], Sequence[str]] | None = None) -> dict[str, Any]:
    folders = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
    return {"validator_connected": True, "required_files": list(FILES),
            "channels": [validate_channel(p, enforcer) for p in folders]}
