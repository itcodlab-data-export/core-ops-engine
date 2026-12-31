"""Feeds 5, 6 and 7: gateway watchdog, opt-out list and one-time review links."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

from ..errors import CoreOSError

PROBES = ("GATEWAY_ALIVE", "TAILSCALE_UP")
STALE_AFTER_S = 600  # two missed 5-minute heartbeats
LINK_TTL = timedelta(minutes=10)
TAILSCALE = ipaddress.ip_network("100.64.0.0/10")
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]{0,63}")
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}")
_TOKEN = re.compile(r"[A-Za-z0-9_\-]{16,512}")


class PublicBindForbiddenError(CoreOSError):
    """A review link would point outside this machine and the Tailscale range."""


# ---------------- feed 5 ----------------
def watchdog(reading: Mapping[str, Any], now: datetime) -> dict[str, Any]:
    """reading: state, reason, heartbeat_at, probes = {name: (ok, latency_ms)}. Healthy needs fresh proof of everything."""
    at, probes = reading["heartbeat_at"], reading["probes"]
    age = None if at is None else (now - at).total_seconds()
    stale = age is None or not 0 <= age <= STALE_AFTER_S
    rows = [{"name": p, "result": "UNKNOWN" if p not in probes else "UP" if probes[p][0] is True else "DOWN",
             "latency_ms": probes[p][1] if p in probes else None} for p in PROBES]
    degraded = reading["state"] == "GATEWAY_DEGRADED"
    healthy = reading["state"] == "HEALTHY" and not stale and all(r["result"] == "UP" for r in rows)
    return {"state": "GATEWAY_DEGRADED" if degraded else "HEALTHY" if healthy else "UNKNOWN", "degraded": degraded,
            "reason": reading["reason"], "heartbeat_at": at, "heartbeat_age_s": None if age is None else max(0, round(age)),
            "heartbeat_stale": stale, "probes": rows}


# ---------------- feed 6 ----------------
def encode_cursor(version: int, row_id: int) -> str:
    return base64.urlsafe_b64encode(f"{version}.{row_id}".encode()).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> tuple[int, int] | None:
    if cursor is None:
        return None
    try:
        text = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True).decode("ascii")
    except ValueError:
        raise ValueError("cursor invalid") from None
    if not re.fullmatch(r"\d{1,18}\.\d{1,18}", text, re.ASCII):
        raise ValueError("cursor invalid")
    version, row_id = text.split(".")
    return int(version), int(row_id)


def mask(contact_key: str) -> str:
    """The stored HMAC hashed again: a row can be recognised, not matched to a person or to the database."""
    return "c_" + hashlib.sha256(f"control-ui-v1|{contact_key}".encode()).hexdigest()[:16]


def suppression(rows: Iterable[Mapping[str, Any]], limit: int, *, scope: str, tenant_ref: str | None = None,
                version: int | None = None, total: int | None = None) -> dict[str, Any]:
    """rows, newest first, at most limit + 1: row_id, suppression_version, contact_key, reason, source, created_at."""
    if scope not in ("global", "tenant") or (scope == "tenant") != bool(tenant_ref and _REF.fullmatch(tenant_ref)):
        raise ValueError("scope invalid")
    found = list(rows)
    keys = [(r["suppression_version"], r["row_id"]) for r in found]
    if any(a <= b for a, b in zip(keys, keys[1:])):  # paging by version only works on a strictly falling list
        raise ValueError("entries must be sorted, newest first")
    shown = found[:limit]
    return {"scope": scope, "suppression_version": version, "total": total, "entries": [
        {"contact_ref": mask(r["contact_key"]), "suppression_version": r["suppression_version"],
         "reason": r["reason"] if _LABEL.fullmatch(r["reason"]) else "HIDDEN",
         "source": r["source"] if _LABEL.fullmatch(r["source"]) else "HIDDEN", "created_at": r["created_at"]} for r in shown],
        "next_cursor": encode_cursor(*keys[limit - 1]) if len(found) > limit else None}


# ---------------- feed 7 ----------------
def check_bind(host: Any, port: Any) -> tuple[str, int]:
    """A literal 127.0.0.1 or 100.64.0.0/10 address. Names are refused: a name can be pointed anywhere."""
    try:
        ip = ipaddress.IPv4Address(host if isinstance(host, str) else "")
    except ValueError:
        raise PublicBindForbiddenError("review host refused") from None
    if str(ip) != "127.0.0.1" and ip not in TAILSCALE:
        raise PublicBindForbiddenError("review host refused")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("review port invalid")
    return str(ip), port


def review_link(ticket_id: str, token: str, host: str, port: int, issued_at: datetime) -> dict[str, Any]:
    """The token is in the fragment, which a browser never sends to a server or puts into a referrer."""
    host, port = check_bind(host, port)
    if not _REF.fullmatch(ticket_id) or not _TOKEN.fullmatch(token):
        raise ValueError("review link input invalid")
    return {"ticket_id": ticket_id, "url": f"http://{host}:{port}/review/{ticket_id}#token={token}",
            "expires_at": issued_at + LINK_TTL}
