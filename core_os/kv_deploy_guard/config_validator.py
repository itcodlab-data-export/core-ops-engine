"""Reads a Wrangler config (TOML or JSON text) and lists every reason not to deploy it.

Allow-list: a key that is not known to be harmless is a problem. Findings carry a code and a key name, never a value.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any, Mapping

GUARDED_ENTRY = "src/hardened.ts"
LEGACY_ENTRY = "src/index.ts"  # serves the cache without the internal-only guard
KV_BINDING = "UI_CACHE"
ID_VAR = "KV_NAMESPACE_ID"
_ALLOWED = {"$schema", "name", "main", "compatibility_date", "workers_dev", "preview_urls", "vars", "kv_namespaces"}
_PUBLIC = {"route", "routes", "custom_domain", "custom_domains", "env", "triggers", "assets", "site"}
_PLACEHOLDER = re.compile(r"replace|placeholder|your|change|todo|xxx|<|__|\$\{", re.I)


@dataclass(frozen=True)
class Problem:
    code: str
    where: str = ""

    def __str__(self) -> str:
        return f"{self.code} ({self.where})" if self.where else self.code


def namespace_id_code(value: Any) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return "KV_ID_MISSING"
    if not isinstance(value, str):
        return "KV_ID_INVALID"
    if _PLACEHOLDER.search(value) or (len(value) > 1 and len(set(value)) == 1):
        return "KV_ID_PLACEHOLDER"
    return None if re.fullmatch(r"[0-9a-f]{32}", value) else "KV_ID_INVALID"


def parse(text: str, kind: str) -> tuple[dict[str, Any] | None, list[Problem]]:
    try:
        if kind == "toml":
            doc = tomllib.loads(text)
        elif kind == "json":
            doc = json.loads(text, object_pairs_hook=_no_duplicates)
        else:
            return None, [Problem("CONFIG_KIND_UNKNOWN")]
    except (ValueError, RecursionError):  # includes TOMLDecodeError and JSONDecodeError
        return None, [Problem("CONFIG_UNREADABLE")]
    if not isinstance(doc, dict) or not doc:
        return None, [Problem("CONFIG_EMPTY")]
    return doc, []


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):  # a second workers_dev could override the one we check
        raise ValueError("duplicate key")
    return out


def _entry(main: Any) -> list[Problem]:
    path = main.removeprefix("./").removeprefix("../") if isinstance(main, str) else ""
    if path == GUARDED_ENTRY:
        return []
    return [Problem("ENTRY_UNGUARDED" if path == LEGACY_ENTRY else "ENTRY_UNKNOWN", "main")]


def _kv(config: Mapping[str, Any]) -> list[Problem]:
    out = []
    spaces, variables = config.get("kv_namespaces"), config.get("vars")
    binding = spaces[0] if isinstance(spaces, list) and len(spaces) == 1 and isinstance(spaces[0], dict) else None
    if binding is None or binding.get("binding") != KV_BINDING:
        out.append(Problem("KV_BINDING_MISMATCH", "kv_namespaces"))
    if binding is not None and set(binding) - {"binding", "id"}:
        out.append(Problem("KV_BINDING_EXTRA_FIELD", "kv_namespaces"))
    if not isinstance(variables, dict) or set(variables) != {ID_VAR}:
        out.append(Problem("VARS_MISMATCH", "vars"))
    var_id = variables.get(ID_VAR) if isinstance(variables, dict) else None
    bound_id = binding.get("id") if binding else None
    for value, where in ((bound_id, "kv_namespaces.id"), (var_id, f"vars.{ID_VAR}")):
        code = namespace_id_code(value)
        if code:
            out.append(Problem(code, where))
    if bound_id != var_id:
        out.append(Problem("KV_ID_DIFFERS", "kv_namespaces.id"))
    return out


def validate_worker(text: str, kind: str) -> list[Problem]:
    """Problems of the cache worker's own config. Empty = safe."""
    config, out = parse(text, kind)
    if config is None:
        return out
    for key in sorted(config):
        if key in _PUBLIC:
            out.append(Problem("PUBLIC_EXPOSURE", key))
        elif key not in _ALLOWED:
            out.append(Problem("KEY_NOT_ALLOWED", key if re.fullmatch(r"\w{1,40}", key) else "?"))
    for key, code in (("workers_dev", "WORKERS_DEV_NOT_OFF"), ("preview_urls", "PREVIEW_URLS_NOT_OFF")):
        if config.get(key) is not False:  # missing means on
            out.append(Problem(code, key))
    if not isinstance(config.get("name"), str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", config["name"]):
        out.append(Problem("NAME_INVALID", "name"))
    return out + _entry(config.get("main")) + _kv(config)


def validate_consumer(text: str, kind: str, worker_name: str) -> list[Problem]:
    """The caller must reach the cache worker through exactly one service binding: that is the private access path."""
    config, out = parse(text, kind)
    if config is None:
        return out
    services = config.get("services")
    bound = [s for s in services if isinstance(s, dict) and s.get("service") == worker_name] \
        if isinstance(services, list) else []
    if len(bound) != 1 or not isinstance(bound[0].get("binding"), str) or not bound[0]["binding"]:
        out.append(Problem("SERVICE_BINDING_MISSING", "services"))
    return out
