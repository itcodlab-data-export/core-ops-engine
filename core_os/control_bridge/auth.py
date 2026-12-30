"""Bearer auth and roles, identical in behaviour to api/auth.py. Fail closed.

core_os cannot import api (api sits on top of core_os), so the rules are repeated here. The token that
matches decides the role; nothing the client says about its role is read.
  CONTROL_API_TOKEN           -> ADMIN (required; without it every call is 403)
  CONTROL_API_TOKEN_OPERATOR  -> OPERATOR (optional)
  CONTROL_API_TOKEN_AUDITOR   -> AUDITOR (optional, read-only)
A token under 32 characters, or one shared by two roles, makes the whole config invalid.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Mapping

from .errors import Forbidden, Unauthenticated

ENV_BY_ROLE: Mapping[str, str] = {
    "ADMIN": "CONTROL_API_TOKEN",
    "OPERATOR": "CONTROL_API_TOKEN_OPERATOR",
    "AUDITOR": "CONTROL_API_TOKEN_AUDITOR",
}
MIN_TOKEN_LEN = 32
READERS = frozenset(ENV_BY_ROLE)
OPERATORS = frozenset({"ADMIN", "OPERATOR"})


@dataclass(frozen=True)
class Principal:
    role: str

    @property
    def actor(self) -> str:
        return f"control:{self.role.lower()}"

    def need(self, allowed: frozenset[str]) -> "Principal":
        if self.role not in allowed:
            raise Forbidden("ROLE_NOT_ALLOWED")
        return self


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).digest()


@dataclass(frozen=True)
class AuthConfig:
    """SHA-256 digests by role; plain tokens are not kept."""
    digests: Mapping[str, bytes] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AuthConfig":
        source = os.environ if env is None else env
        tokens = {role: t for role, name in ENV_BY_ROLE.items() if (t := source.get(name, ""))}
        valid = ("ADMIN" in tokens and all(len(t) >= MIN_TOKEN_LEN and t == t.strip() for t in tokens.values())
                 and len(set(tokens.values())) == len(tokens))
        return cls({role: _digest(t) for role, t in tokens.items()} if valid else {})

    def authenticate(self, header: str | None) -> Principal:
        if "ADMIN" not in self.digests:
            raise Forbidden("AUTH_NOT_CONFIGURED")
        scheme, _, token = (header or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Unauthenticated()
        given, matched = _digest(token), None
        for role, want in self.digests.items():  # always compare every role: no early exit
            if hmac.compare_digest(given, want):
                matched = role
        if matched is None:
            raise Unauthenticated()
        return Principal(matched)
