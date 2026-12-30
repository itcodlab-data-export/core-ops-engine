"""Bearer auth and role guard. Fail closed.

Roles come from the server side only: the token that matches decides the role, and nothing the
client claims about its role is read.
  CONTROL_API_TOKEN           -> ADMIN (required; without it every /api/ call is 403)
  CONTROL_API_TOKEN_OPERATOR  -> OPERATOR (optional)
  CONTROL_API_TOKEN_AUDITOR   -> AUDITOR (optional, read-only)
A token under 32 characters, or one shared by two roles, makes the whole config invalid.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Callable, Literal, Mapping

from fastapi import Request
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from .errors import ControlError, Forbidden, Unauthenticated
from .responses import error_response

Role = Literal["ADMIN", "OPERATOR", "AUDITOR"]
ENV_BY_ROLE: Mapping[Role, str] = {
    "ADMIN": "CONTROL_API_TOKEN",
    "OPERATOR": "CONTROL_API_TOKEN_OPERATOR",
    "AUDITOR": "CONTROL_API_TOKEN_AUDITOR",
}
MIN_TOKEN_LEN = 32
PROTECTED_PREFIX = "/api/"


@dataclass(frozen=True)
class Principal:
    role: Role

    @property
    def actor(self) -> str:
        return f"control:{self.role.lower()}"


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).digest()


@dataclass(frozen=True)
class AuthConfig:
    """SHA-256 digests by role; plain tokens are not kept."""
    digests: Mapping[Role, bytes] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AuthConfig":
        source = os.environ if env is None else env
        tokens = {role: source.get(name, "") for role, name in ENV_BY_ROLE.items()}
        tokens = {role: t for role, t in tokens.items() if t}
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


class AuthMiddleware:
    """Authenticates before routing and body parsing, so a stranger learns nothing about the API."""

    def __init__(self, app: ASGIApp, config: AuthConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"].startswith(PROTECTED_PREFIX):
            try:
                principal = self.config.authenticate(Headers(scope=scope).get("authorization"))
            except ControlError as exc:
                await error_response(exc)(scope, receive, send)
                return
            scope.setdefault("state", {})["principal"] = principal
        await self.app(scope, receive, send)


def require(*roles: Role) -> Callable[[Request], Principal]:
    """Role guard. A request that somehow skipped the middleware has no principal: 401."""
    def guard(request: Request) -> Principal:
        principal = request.scope.get("state", {}).get("principal")
        if not isinstance(principal, Principal):
            raise Unauthenticated()
        if principal.role not in roles:
            raise Forbidden("ROLE_NOT_ALLOWED")
        return principal
    return guard


READ = require("ADMIN", "OPERATOR", "AUDITOR")
OPERATE = require("ADMIN", "OPERATOR")
ADMIN_ONLY = require("ADMIN")
