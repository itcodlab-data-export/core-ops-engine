"""Strict env-only typed settings loader (fail closed).

Every value comes from the process environment (or CI secrets). A missing, blank or
malformed variable raises MissingConfigError naming the variable, never its value.
repr() of Settings shows only which fields are set.
"""
from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Mapping

from ..errors import CoreOSError
from ..secret_broker import _register as register_secret  # feeds RedactingFilter

ROOT_ENV = re.compile(r"^ROOT_MASTER_KEY_V(\d+)$")
HTTPS_URL = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?$")
DSN = re.compile(r"^postgres(?:ql)?://[^\s]+$")
SAFE_SSLMODES = ("require", "verify-ca", "verify-full")
ADAPTER_NAME = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
MIN_SECRET_BYTES = 32
MIN_TOKEN_CHARS = 24


class MissingConfigError(CoreOSError):
    """A required setting is missing, blank or invalid. Names the variable only."""

    def __init__(self, var: str, problem: str = "missing or blank") -> None:
        super().__init__(f"config {var}: {problem}")
        self.var = var
        self.problem = problem


@dataclass(frozen=True, repr=False)
class Settings:
    neon_dsn: str
    eac_url: str
    eac_sync_token: str
    eac_revalidate_token: str
    root_master_keys: Mapping[int, bytes]
    backup_master_key: bytes
    webhook_hmac_secret: bytes
    erasure_hmac_key: bytes
    alert_url: str
    adapter_endpoints: Mapping[str, str]

    def __repr__(self) -> str:
        return "Settings(" + ", ".join(f"{f.name}=[REDACTED]" for f in fields(self)) + ")"


def _required(env: Mapping[str, str], var: str) -> str:
    raw = env.get(var)
    if raw is None or not raw.strip():
        raise MissingConfigError(var)
    return raw.strip()


def _secret(env: Mapping[str, str], var: str, exact: int | None = None) -> bytes:
    raw = _required(env, var)
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        raise MissingConfigError(var, "not valid base64") from None
    if (exact is not None and len(key) != exact) or len(key) < MIN_SECRET_BYTES:
        raise MissingConfigError(var, f"must decode to {exact or MIN_SECRET_BYTES}+ bytes")
    register_secret(raw)
    return key


def _https(env: Mapping[str, str], var: str) -> str:
    url = _required(env, var)
    if not HTTPS_URL.match(url):
        raise MissingConfigError(var, "must be a plain https:// URL (no query, no credentials)")
    return url


def _token(env: Mapping[str, str], var: str) -> str:
    tok = _required(env, var)
    if len(tok) < MIN_TOKEN_CHARS or any(c.isspace() for c in tok):
        raise MissingConfigError(var, f"must be {MIN_TOKEN_CHARS}+ chars, no spaces")
    register_secret(tok)
    return tok


def _dsn(env: Mapping[str, str]) -> str:
    dsn = _required(env, "NEON_DSN")
    if not DSN.match(dsn):
        raise MissingConfigError("NEON_DSN", "must be a DSN with the postgresql scheme")
    mode = re.search(r"[?&]sslmode=([a-z-]+)", dsn)
    if not mode or mode.group(1) not in SAFE_SSLMODES:
        raise MissingConfigError("NEON_DSN", "sslmode must be require, verify-ca or verify-full")
    register_secret(dsn)
    return dsn


def _roots(env: Mapping[str, str]) -> dict[int, bytes]:
    roots = {int(m.group(1)): _secret(env, name, 32) for name in env if (m := ROOT_ENV.match(name))}
    if not roots:
        raise MissingConfigError("ROOT_MASTER_KEY_V<n>")
    return roots


def _adapters(env: Mapping[str, str]) -> dict[str, str]:
    raw = _required(env, "ADAPTER_ENDPOINTS")
    out: dict[str, str] = {}
    for item in raw.split(","):
        name, sep, url = item.strip().partition("=")
        if not sep or not ADAPTER_NAME.match(name) or not HTTPS_URL.match(url) or name in out:
            raise MissingConfigError("ADAPTER_ENDPOINTS", "expected name=https://... pairs, unique names")
        out[name] = url
    return out


def check_key_separation(s: Settings) -> None:
    """BACKUP != every ROOT; webhook / erasure keys and the two EAC tokens all distinct."""
    roots = set(s.root_master_keys.values())
    if s.backup_master_key in roots:
        raise MissingConfigError("BACKUP_MASTER_KEY", "must differ from every ROOT_MASTER_KEY")
    named = {"WEBHOOK_HMAC_SECRET": s.webhook_hmac_secret, "ERASURE_HMAC_KEY": s.erasure_hmac_key}
    for var, key in named.items():
        if key in roots or key == s.backup_master_key:
            raise MissingConfigError(var, "must differ from root and backup keys")
    if s.webhook_hmac_secret == s.erasure_hmac_key:
        raise MissingConfigError("ERASURE_HMAC_KEY", "must differ from WEBHOOK_HMAC_SECRET")
    if s.eac_sync_token == s.eac_revalidate_token:
        raise MissingConfigError("EAC_REVALIDATE_TOKEN", "must differ from EAC_SYNC_TOKEN")


def load_settings(env: Mapping[str, str] | None = None, *, check_separation: bool = True) -> Settings:
    """Read and validate every setting. Raises MissingConfigError on the first problem."""
    env = os.environ if env is None else env
    s = Settings(
        neon_dsn=_dsn(env),
        eac_url=_https(env, "EAC_WORKER_URL"),
        eac_sync_token=_token(env, "EAC_SYNC_TOKEN"),
        eac_revalidate_token=_token(env, "EAC_REVALIDATE_TOKEN"),
        root_master_keys=MappingProxyType(_roots(env)),
        backup_master_key=_secret(env, "BACKUP_MASTER_KEY", 32),
        webhook_hmac_secret=_secret(env, "WEBHOOK_HMAC_SECRET"),
        erasure_hmac_key=_secret(env, "ERASURE_HMAC_KEY"),
        alert_url=_https(env, "CORE_OS_ALERT_URL"),
        adapter_endpoints=MappingProxyType(_adapters(env)),
    )
    if check_separation:
        check_key_separation(s)
    return s
