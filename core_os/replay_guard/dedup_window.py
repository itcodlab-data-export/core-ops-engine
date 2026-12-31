"""Deterministic contact fingerprint and replay detector, shared by every adapter.

canonical_email: lower-case, drop a +tag, drop dots in the local part for Gmail only, googlemail -> gmail.
The fingerprint is an HMAC over tenant | canonical contact | action, so two tenants never collide and
the same person cannot get the same action twice inside the window through a different adapter.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta
from typing import Protocol

from ..errors import DuplicateDispatchError

GMAIL = {"gmail.com", "googlemail.com"}
MULTI_LABEL = {"co.in", "net.in", "org.in", "co.uk", "org.uk", "ltd.uk", "com.au", "co.nz", "com.sg"}


def canonical_email(email: str) -> str:
    local, at, domain = email.strip().lower().rpartition("@")
    domain = domain.rstrip(".")
    if not at or not local or "." not in domain:
        raise ValueError("not an email address")
    local = local.split("+", 1)[0]
    if domain in GMAIL:
        local, domain = local.replace(".", ""), "gmail.com"
    if not local:
        raise ValueError("empty local part")
    return f"{local}@{domain}"


def root_domain(email_or_host: str) -> str:
    host = email_or_host.strip().lower().rpartition("@")[2].rstrip(".")
    labels = host.split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL else 2
    return ".".join(labels[-n:])


class SeenStore(Protocol):
    def get(self, fingerprint: str) -> datetime | None: ...
    def put(self, fingerprint: str, at: datetime) -> None: ...


class MemoryStore:
    def __init__(self) -> None:
        self._d: dict[str, datetime] = {}

    def get(self, fingerprint: str) -> datetime | None:
        return self._d.get(fingerprint)

    def put(self, fingerprint: str, at: datetime) -> None:
        self._d[fingerprint] = at


class ReplayGuard:
    def __init__(self, key: bytes, window: timedelta, store: SeenStore | None = None) -> None:
        if len(key) < 32 or window <= timedelta(0):
            raise ValueError("need a 32-byte key and a positive window")
        self._key, self._window, self._store = key, window, store or MemoryStore()

    def __repr__(self) -> str:
        return f"ReplayGuard(window={self._window}, key=[REDACTED])"

    def fingerprint(self, tenant_id: str, email: str, action_ref: str) -> str:
        if not tenant_id or not action_ref or "|" in tenant_id + action_ref:
            raise ValueError("tenant_id and action_ref are required")
        body = f"{tenant_id}|{canonical_email(email)}|{action_ref}"
        return hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()

    def admit(self, tenant_id: str, email: str, action_ref: str, now: datetime) -> str:
        """Record and return the fingerprint, or raise DuplicateDispatchError inside the window."""
        if now.tzinfo is None:
            raise ValueError("now needs a timezone")
        fp = self.fingerprint(tenant_id, email, action_ref)
        seen = self._store.get(fp)
        if seen is not None and now - seen < self._window:
            raise DuplicateDispatchError(f"replay blocked for {fp[:12]}")
        self._store.put(fp, now)
        return fp
