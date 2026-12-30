"""Explicit egress config validator (CORE-017).

A client must be told how it reaches the network: either an explicitly declared
direct route or one configured proxy. A missing or malformed config raises
EgressConfigError (fail closed). There is no silent fallback to direct, and no
rotation: one validated route per account session.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .errors import EgressConfigError
from .urlparts import split_url

MODES = ("direct", "proxy")
PROXY_SCHEMES = ("http", "https")


@dataclass(frozen=True)
class EgressConfig:
    mode: str
    proxy_url: str | None = None

    @property
    def is_proxy(self) -> bool:
        return self.mode == "proxy"


def validate_egress(cfg: EgressConfig | None) -> EgressConfig:
    if cfg is None:
        raise EgressConfigError("egress config missing: refusing unconfigured direct fallback")
    if cfg.mode not in MODES:
        raise EgressConfigError(f"egress mode must be one of {MODES}")
    if cfg.mode == "direct":
        if cfg.proxy_url:
            raise EgressConfigError("direct egress must not carry a proxy_url")
        return cfg
    if not cfg.proxy_url:
        raise EgressConfigError("proxy egress needs a proxy_url")
    try:
        parts = split_url(cfg.proxy_url)
    except ValueError as exc:
        raise EgressConfigError("proxy_url is not a valid http(s)://host:port") from exc
    if parts.scheme not in PROXY_SCHEMES or not parts.host:
        raise EgressConfigError("proxy_url must be http(s)://host:port")
    if parts.userinfo:
        raise EgressConfigError("proxy_url must not embed credentials (use env / secret broker)")
    if parts.port is None:
        raise EgressConfigError("proxy_url must name an explicit port")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise EgressConfigError("proxy_url must be scheme://<host>:<port> only")
    return cfg


def egress_from_env(account_key: str, env: Mapping[str, str]) -> EgressConfig:
    """Read CORE_OS_EGRESS_MODE_<KEY> / CORE_OS_EGRESS_PROXY_<KEY>. Missing -> EgressConfigError."""
    suffix = "".join(c if c.isalnum() else "_" for c in account_key).upper()
    mode = env.get(f"CORE_OS_EGRESS_MODE_{suffix}")
    if not mode:
        raise EgressConfigError("egress mode not configured for this account")
    proxy = env.get(f"CORE_OS_EGRESS_PROXY_{suffix}") or None
    return validate_egress(EgressConfig(mode=mode.strip().lower(), proxy_url=proxy))
