"""Fail-closed runtime configuration.

The public engine ships with no live endpoint, DSN, Worker URL, key or business policy.
Everything runtime-specific is read from environment variables and one private JSON policy
file outside the repository. Anything missing or unsafe raises ConfigError, so a fresh
clone of this repository cannot connect to anything or send anything.

Environment (all required):
  CORE_OS_DB_DSN          Postgres DSN; TLS required (sslmode=require / verify-ca / verify-full)
  CORE_OS_EAC_URL         EAC Worker base URL, https only
  EAC_SYNC_TOKEN          bearer token for EAC /sync      (>= 32 chars)
  EAC_REVALIDATE_TOKEN    bearer token for EAC /revalidate (>= 32 chars, differs from the sync token)
  INBOUND_SIGNING_KEY     base64, >= 32 bytes, HMAC key for the inbound return loop
  ROOT_MASTER_KEY_V<n>    base64 32-byte root keys (at least one)
  BACKUP_MASTER_KEY       base64 32-byte backup key, different from every root key
  CORE_OS_POLICY_PATH     absolute path of the private policy JSON (outside this repository)
"""
from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import psycopg

from .errors import ConfigError, SecretBrokerError
from .secret_broker import BackupCipher, KeyRing, register_secret

REPO_ROOT = Path(__file__).resolve().parent.parent
REQUIRED_ENV = ("CORE_OS_DB_DSN", "CORE_OS_EAC_URL", "EAC_SYNC_TOKEN", "EAC_REVALIDATE_TOKEN",
                "INBOUND_SIGNING_KEY", "BACKUP_MASTER_KEY", "CORE_OS_POLICY_PATH")
TLS_MODES = {"require", "verify-ca", "verify-full"}
MIN_TOKEN_LEN = 32
HTTPS_URL = re.compile(r"^https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?$")


@dataclass(frozen=True)
class RuntimePolicy:
    branch_policy: Mapping[str, frozenset[str]]
    inbound_form_source: str


@dataclass(frozen=True)
class RuntimeConfig:
    db_dsn: str = field(repr=False)
    eac_url: str
    eac_sync_token: str = field(repr=False)
    eac_revalidate_token: str = field(repr=False)
    inbound_signing_key: bytes = field(repr=False)
    keyring: KeyRing = field(repr=False)
    backup: BackupCipher = field(repr=False)
    policy: RuntimePolicy

    def __repr__(self) -> str:
        return (f"RuntimeConfig(eac_url={self.eac_url!r}, branches={len(self.policy.branch_policy)}, "
                "secrets=[REDACTED])")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "RuntimeConfig":
        env = os.environ if env is None else env
        missing = [k for k in REQUIRED_ENV if not env.get(k)]
        if missing:
            raise ConfigError(f"missing runtime config: {', '.join(missing)}")
        dsn = _dsn(env["CORE_OS_DB_DSN"])
        url = _https_url(env["CORE_OS_EAC_URL"])
        sync_t = _token("EAC_SYNC_TOKEN", env["EAC_SYNC_TOKEN"])
        reval_t = _token("EAC_REVALIDATE_TOKEN", env["EAC_REVALIDATE_TOKEN"])
        if sync_t == reval_t:
            raise ConfigError("EAC_SYNC_TOKEN and EAC_REVALIDATE_TOKEN must differ")
        signing = _b64key("INBOUND_SIGNING_KEY", env["INBOUND_SIGNING_KEY"])
        try:
            ring = KeyRing.from_env(env)
            backup = BackupCipher.from_env(ring, env)
        except SecretBrokerError as exc:
            raise ConfigError(str(exc)) from None
        policy = load_policy(env["CORE_OS_POLICY_PATH"])
        for secret in (dsn, sync_t, reval_t, env["INBOUND_SIGNING_KEY"]):
            register_secret(secret)
        return cls(dsn, url, sync_t, reval_t, signing, ring, backup, policy)


def _dsn(raw: str) -> str:
    try:
        info = psycopg.conninfo.conninfo_to_dict(raw)
    except psycopg.ProgrammingError:
        raise ConfigError("CORE_OS_DB_DSN is not a valid DSN") from None
    if info.get("sslmode") not in TLS_MODES:
        raise ConfigError("CORE_OS_DB_DSN must require TLS (sslmode=require, verify-ca or verify-full)")
    if not info.get("host"):
        raise ConfigError("CORE_OS_DB_DSN has no host")
    return raw


def _https_url(raw: str) -> str:
    if not HTTPS_URL.match(raw):
        raise ConfigError("CORE_OS_EAC_URL must be a plain https URL (no credentials, query or fragment)")
    return raw.rstrip("/")


def _token(name: str, raw: str) -> str:
    if len(raw) < MIN_TOKEN_LEN or any(c.isspace() for c in raw):
        raise ConfigError(f"{name} must be at least {MIN_TOKEN_LEN} characters, no spaces")
    return raw


def _b64key(name: str, raw: str) -> bytes:
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        raise ConfigError(f"{name} is not valid base64") from None
    if len(key) < 32:
        raise ConfigError(f"{name} must decode to at least 32 bytes")
    return key


def load_policy(path_str: str) -> RuntimePolicy:
    path = Path(path_str)
    if not path.is_absolute():
        raise ConfigError("CORE_OS_POLICY_PATH must be absolute")
    resolved = path.resolve()
    if resolved == REPO_ROOT or REPO_ROOT in resolved.parents:
        raise ConfigError("the private policy file must live outside the repository")
    try:
        data: Any = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ConfigError("policy file missing or not valid JSON") from None
    if not isinstance(data, dict):
        raise ConfigError("policy file must be a JSON object")
    branches = data.get("branch_policy")
    if not isinstance(branches, dict) or not branches:
        raise ConfigError("policy.branch_policy must be a non-empty object")
    clean: dict[str, frozenset[str]] = {}
    for branch, accounts in branches.items():
        if not isinstance(branch, str) or not branch or not isinstance(accounts, list) or not accounts \
                or not all(isinstance(a, str) and a for a in accounts):
            raise ConfigError("policy.branch_policy entries must map a branch to a non-empty list of account ids")
        clean[branch] = frozenset(accounts)
    source = data.get("inbound_form_source")
    if not isinstance(source, str) or not source:
        raise ConfigError("policy.inbound_form_source must be a non-empty string")
    return RuntimePolicy(clean, source)
