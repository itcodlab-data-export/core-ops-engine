"""SI*: strictly read-only ad telemetry adapter.

- The token's granted scopes must include ads_read and must hold no write scope;
  otherwise the adapter refuses to start (a write-capable token is never used here).
- Only GET is ever issued. Any other verb, or a path or parameter that names a write or
  mutate action, raises ReadOnlyViolation before the transport is touched.
Env: ANALYTICS_BASE_URL, ANALYTICS_TOKEN.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from ..errors import ProviderContractChanged
from .base import AdapterError, EndpointConfig, ReadOnlyViolation, Transport

ENV_PREFIX = "ANALYTICS"
REQUIRED_SCOPE = "ads_read"
WRITE_SCOPES = {"ads_management", "business_management", "pages_manage_ads", "pages_manage_posts",
                "pages_manage_metadata", "instagram_content_publish", "leads_retrieval_write"}
ALLOWED_METHODS = {"GET"}
MUTATE_WORDS = re.compile(
    r"(?i)(?:^|[/_\-.?&=])(create|update|delete|remove|edit|mutate|pause|resume|activate|deactivate|"
    r"archive|publish|boost|duplicate|copy|apply|patch|post|put)(?:$|[/_\-.?&=])")
PARAM_OK = re.compile(r"[A-Za-z0-9_,.:\-]{1,300}")
PATH_OK = re.compile(r"^[A-Za-z0-9_/.\-]{1,200}$")


def _scope_error(scopes: Iterable[str]) -> str | None:
    have = {s.strip() for s in scopes}
    if REQUIRED_SCOPE not in have:
        return "token lacks ads_read"
    writes = sorted(have & WRITE_SCOPES | {s for s in have if s.endswith(("_write", "_manage", "_publish"))})
    if writes:
        return f"token holds write scope(s): {','.join(writes)}"
    return None


class ReadOnlyAnalyticsAdapter:
    def __init__(self, transport: Transport, config: EndpointConfig, granted_scopes: Iterable[str]) -> None:
        err = _scope_error(granted_scopes)
        if err:
            raise ReadOnlyViolation(err)
        self._t, self._cfg = transport, config

    @classmethod
    def from_env(cls, transport: Transport, granted_scopes: Iterable[str],
                 env: Mapping[str, str] | None = None) -> "ReadOnlyAnalyticsAdapter":
        return cls(transport, EndpointConfig.from_env(ENV_PREFIX, env), granted_scopes)

    def __repr__(self) -> str:
        return f"ReadOnlyAnalyticsAdapter({self._cfg!r})"

    @staticmethod
    def guard(method: str, path: str, params: Mapping[str, Any] | None = None) -> None:
        """Raise ReadOnlyViolation unless this is a plain read."""
        if method.upper() not in ALLOWED_METHODS:
            raise ReadOnlyViolation(f"method {method.upper()} is not allowed (read-only)")
        if not PATH_OK.match(path) or ".." in path:
            raise AdapterError("path has unexpected characters")
        if MUTATE_WORDS.search(path):
            raise ReadOnlyViolation("path names a write action")
        for k, v in (params or {}).items():
            if not PARAM_OK.fullmatch(str(k)) or not PARAM_OK.fullmatch(str(v)):
                raise AdapterError(f"parameter {k} has unexpected characters")
            if k.lower().lstrip("_") == "method" and str(v).upper() != "GET":
                raise ReadOnlyViolation("method override is not allowed (read-only)")
            if MUTATE_WORDS.search(f"/{k}/"):
                raise ReadOnlyViolation(f"parameter {k} names a write action")

    def request(self, method: str, path: str, params: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
        self.guard(method, path, params)
        return self.get(path, params)

    def get(self, path: str, params: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
        self.guard("GET", path, params)
        query = "&".join(f"{k}={v}" for k, v in sorted((params or {}).items()))
        url = self._cfg.url(path) + (f"?{query}" if query else "")
        resp = self._t.request("GET", url, headers=self._cfg.headers())
        if resp.status != 200 or not isinstance(resp.body, Mapping):
            raise ProviderContractChanged(f"analytics read failed (status {resp.status})")
        return resp.body

    def insights(self, object_id: str, fields: Iterable[str], date_preset: str = "last_7d") -> Mapping[str, Any]:
        safe = [f for f in fields if re.fullmatch(r"[a-z_]{1,40}", f)]
        if not safe or not re.fullmatch(r"[A-Za-z0-9_]{1,60}", object_id):
            raise AdapterError("bad insights request")
        return self.get(f"{object_id}/insights", {"fields": ",".join(safe), "date_preset": date_preset})
