"""Shared builders for the D1-MEGA tests. Keys are random per run; contacts are HMAC-shaped
hex strings, never addresses; times are fixed UTC values (no wall clock)."""
from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timezone

from core_os.inbound.event_processor import sign

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
SOURCES = ("mail_provider", "social_provider", "website_form", "operator", "provider_sent_check")


def source_keys() -> dict[str, bytes]:
    return {s: os.urandom(32) for s in SOURCES}


def contact(label: str) -> str:
    return hashlib.sha256(f"contact-{label}".encode()).hexdigest()


def event(keys, etype: str, source: str, payload: dict, *, event_id: str, ts: datetime = NOW) -> dict:
    ev = {"event_id": event_id, "source": source, "event_ts": ts.isoformat(), "type": etype, "payload": payload}
    ev["signature"] = sign(ev, keys[source])
    return ev


def b64key(raw: bytes | None = None) -> str:
    return base64.b64encode(raw if raw is not None else os.urandom(32)).decode()
