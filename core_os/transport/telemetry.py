"""Request / response telemetry (CORE-017). Zero secret logging.

Header values are redacted for any sensitive name; URLs keep only host + path
(no query, no fragment, no userinfo); the account is reported as a short hash.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Mapping

from .urlparts import split_url

REDACTED = "[REDACTED]"
SENSITIVE_EXACT = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie"})
SENSITIVE_PARTS = ("token", "secret", "key", "auth", "cookie", "session", "password", "signature", "credential")


def is_sensitive(name: str) -> bool:
    low = name.strip().lower()
    return low in SENSITIVE_EXACT or any(p in low for p in SENSITIVE_PARTS)


def redact_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    return {k: (REDACTED if is_sensitive(k) else v) for k, v in (headers or {}).items()}


def safe_target(url: str) -> str:
    try:
        parts = split_url(url)
    except ValueError:
        return "[UNPARSEABLE]"
    return f"{parts.host}{parts.path or '/'}"


def account_ref(account_id: str) -> str:
    return hashlib.sha256(account_id.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class TelemetryEvent:
    account_ref: str
    method: str
    target: str
    attempt: int
    latency_ms: float
    status: int | None
    outcome: str
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)


TelemetryHook = Callable[[TelemetryEvent], None]


def emit(hook: TelemetryHook | None, event: TelemetryEvent) -> None:
    """Telemetry must never break a request: hook errors are swallowed."""
    if hook is None:
        return
    try:
        hook(event)
    except Exception:  # noqa: BLE001 - observability is best effort by design
        pass
