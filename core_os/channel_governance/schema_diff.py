"""3-YAML schema diff: missing / extra keys, bad TTL or quota bounds, and leaks, before any loader runs.

Input is the parsed mapping of each contract file (policy.yaml, connector.yaml, onboarding.yaml).
Every finding is '<file>:<key>: <rule>' and never carries a value. A report with any finding is not
ok, and a not-ok channel must stay frozen.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from .. import compliance, safety_guard
from . import hygiene
from .catalog import (ACTIONS, CHANNELS, CONTRACT_VERSION, FILES, KEYS, LIMIT_KEYS, MAIL, PIPELINES, PROVIDERS,
                      TIMEOUT_BOUNDS, WARMUP_PROFILES, canonical)

AUTH_MODES = {MAIL: frozenset({"admin_api", "official_oauth2"}), "social": frozenset({"official_oauth2"})}
FORBIDDEN = re.compile(r"(?i)proxy|fingerprint|captcha|stealth|spoof|user_agent|anti_?detect|residential|"
                       r"account_farm|cold_dm|unsolicited|mass_follow|auto_follow|auto_like|scrape|headless")
MAIL_TOKENS = re.compile(r"(?i)^mail\.|smtp|imap|mailbox|cold_?email|cold email|\bdkim\b|\bspf\b|\bdmarc\b|"
                         r"google_workspace|zoho_admin")
SOCIAL_TOKENS = re.compile(r"(?i)meta_graph_api|x_api_v2|linkedin_marketing_api|publish_owned_post|tweet\.")
_ENV = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_SCOPE = re.compile(r"^[a-z][a-z0-9_.:]{1,63}$")


@dataclass(frozen=True)
class DiffReport:
    channel: str
    missing: tuple = ()
    extra: tuple = ()
    invalid: tuple = ()
    leaks: tuple = ()

    @property
    def ok(self) -> bool:
        return not (self.missing or self.extra or self.invalid or self.leaks)

    def findings(self) -> tuple:
        return self.missing + self.extra + self.invalid + self.leaks


def _uniq_subset(v: Any, allowed) -> bool:
    return isinstance(v, list) and bool(v) and len(set(map(str, v))) == len(v) and all(
        isinstance(x, str) and x in allowed for x in v)


def _all_match(v: Any, pat: re.Pattern) -> bool:
    return isinstance(v, list) and bool(v) and len(set(map(str, v))) == len(v) and all(
        isinstance(x, str) and pat.match(x) for x in v)


def _limits(v: dict, lane: str) -> str | None:
    if set(v) != set(LIMIT_KEYS):
        return "limits need exactly hourly, daily, weekly"
    for k in LIMIT_KEYS:
        if type(v[k]) is not int or not 0 <= v[k] <= safety_guard.CEILINGS[f"{lane}_{k}"]:
            return f"limits.{k} outside 0..pinned quota"
    return None if v["hourly"] <= v["daily"] <= v["weekly"] else "limits must rise hourly <= daily <= weekly"


def _rules(file: str, ch: str, lane: str) -> dict:
    lo, hi = TIMEOUT_BOUNDS
    return {
        "policy.yaml": {
            "lane": lambda v: v == lane, "official_api_only": lambda v: v is True,
            "requires_hitl": lambda v: v is True, "allowed_actions": lambda v: _uniq_subset(v, ACTIONS[lane]),
            "jurisdictions": lambda v: _uniq_subset(v, compliance.SUPPORTED)},
        "connector.yaml": {
            "auth_mode": lambda v: v in AUTH_MODES[lane], "providers": lambda v: _uniq_subset(v, PROVIDERS[ch]),
            "api_base_env": lambda v: bool(_ENV.match(v)), "secret_refs": lambda v: _all_match(v, _ENV),
            "scopes": lambda v: _all_match(v, _SCOPE), "timeout_s": lambda v: lo <= v <= hi,
            "browser_automation": lambda v: v is False},
        "onboarding.yaml": {
            "pipeline": lambda v: tuple(v) == PIPELINES[lane], "approval": lambda v: v == "human_owner",
            "warmup_profile": lambda v: v == WARMUP_PROFILES[lane]},
    }[file]


def _check_file(file: str, doc: Mapping, ch: str, lane: str, miss: list, extra: list, bad: list) -> None:
    spec, rules = KEYS[file], _rules(file, ch, lane)
    extra.extend(f"{file}:{k}: unknown key" for k in sorted(map(str, set(doc) - set(spec))))
    for key, kind in spec.items():
        if key not in doc:
            miss.append(f"{file}:{key}: missing")
            continue
        v = doc[key]
        if type(v) is not kind:
            bad.append(f"{file}:{key}: wrong type, want {kind.__name__}")
        elif key == "contract_version" and v != CONTRACT_VERSION:
            bad.append(f"{file}:{key}: must be {CONTRACT_VERSION}")
        elif key == "channel" and v != ch:
            bad.append(f"{file}:{key}: must equal the channel name")
        elif key == "limits" and (err := _limits(v, lane)):
            bad.append(f"{file}:{key}: {err}")
        elif key in rules and not rules[key](v):
            bad.append(f"{file}:{key}: value outside the allowed set or bounds")


def _leaks(file: str, doc: Mapping, lane: str) -> list[str]:
    out = hygiene.scan_doc(doc, file)
    cross = MAIL_TOKENS if lane != MAIL else SOCIAL_TOKENS
    for path, s in hygiene.walk_strings(doc):
        if FORBIDDEN.search(s):
            out.append(f"{file}:{path}: forbidden capability")
        if cross.search(s) or (lane != MAIL and hygiene.domains(s)):
            out.append(f"{file}:{path}: cross-channel leak")
    return sorted(set(out))


def diff_bundle(channel: str, docs: Mapping[str, Any]) -> DiffReport:
    ch = canonical(channel)
    if ch is None or ch != channel:
        return DiffReport("unknown", invalid=("channel: unknown",))
    lane = CHANNELS[ch]
    miss: list[str] = []
    extra = [f"{f}: unknown file" for f in sorted(map(str, set(docs) - set(FILES)))]
    bad: list[str] = []
    leaks: list[str] = []
    for file in FILES:
        doc = docs.get(file)
        if doc is None:
            miss.append(f"{file}: missing file")
        elif not isinstance(doc, Mapping):
            bad.append(f"{file}: not a mapping")
        else:
            _check_file(file, doc, ch, lane, miss, extra, bad)
            leaks.extend(_leaks(file, doc, lane))
    return DiffReport(ch, tuple(miss), tuple(extra), tuple(bad), tuple(leaks))


def diff_all(bundles: Mapping[str, Mapping[str, Any]]) -> dict[str, DiffReport]:
    """Diff every bundle and flag any domain that shows up in more than one channel."""
    reports = {str(k): diff_bundle(k, v if isinstance(v, Mapping) else {}) for k, v in bundles.items()}
    seen: dict[str, set] = {}
    for ch, docs in bundles.items():
        for _, s in hygiene.walk_strings(dict(docs) if isinstance(docs, Mapping) else {}):
            for d in hygiene.domains(s):
                seen.setdefault(d, set()).add(str(ch))
    shared = {ch for owners in seen.values() if len(owners) > 1 for ch in owners}
    for ch in sorted(shared):
        r = reports[ch]
        reports[ch] = DiffReport(r.channel, r.missing, r.extra, r.invalid,
                                 tuple(sorted(set(r.leaks) | {"bundle: domain reused across channels"})))
    return reports
