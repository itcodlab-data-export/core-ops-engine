"""Shared adapter plumbing: env-only endpoint config, an injected transport, HMAC helpers."""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol


class AdapterError(Exception):
    """An adapter refused to act. Callers stop: no side effect."""


class AdapterConfigError(AdapterError):
    """A required environment variable is missing or malformed."""


class ReadOnlyViolation(AdapterError):
    """A read-only adapter was asked to write or mutate."""


@dataclass(frozen=True)
class TransportResponse:
    status: int
    body: Mapping[str, Any]


class Transport(Protocol):
    def request(self, method: str, url: str, *, headers: Mapping[str, str],
                json_body: Mapping[str, Any] | None = None) -> TransportResponse:
        """Perform one HTTP request. Injected by the caller; never built in this package."""


@dataclass(frozen=True)
class EndpointConfig:
    base_url: str
    token: str = field(repr=False)

    def __repr__(self) -> str:
        return f"EndpointConfig(base_url={self.base_url!r}, token=[REDACTED])"

    @classmethod
    def from_env(cls, prefix: str, env: Mapping[str, str] | None = None) -> "EndpointConfig":
        """Read <PREFIX>_BASE_URL and <PREFIX>_TOKEN. Both required, https only."""
        env = os.environ if env is None else env
        url = (env.get(f"{prefix}_BASE_URL") or "").strip().rstrip("/")
        token = (env.get(f"{prefix}_TOKEN") or "").strip()
        if not url or not token:
            raise AdapterConfigError(f"{prefix}_BASE_URL and {prefix}_TOKEN must be set")
        if not url.startswith("https://") or not _host(url):
            raise AdapterConfigError(f"{prefix}_BASE_URL must be an https URL")
        return cls(url, token)

    def url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}


def _host(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0].split("@")[-1].split(":")[0]


def hmac_hex(key: bytes, value: str) -> str:
    if len(key) < 32:
        raise AdapterConfigError("HMAC key must be at least 32 bytes")
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def contact_hmac(key: bytes, email: str) -> str:
    """Contacts are stored as HMACs only (zero PII). Email is normalised first."""
    return hmac_hex(key, email.strip().lower())


def email_domain(email: str) -> str:
    local, at, domain = email.strip().lower().rpartition("@")
    if not at or not local or "." not in domain:
        raise AdapterError("not an email address")
    return domain
