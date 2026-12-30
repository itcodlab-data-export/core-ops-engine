"""Zero-PII alert payloads for GATEWAY_DEGRADED (CORE-018).

The alert URL is read only from the environment (CORE_OS_ALERT_URL), never from
code or config files. Payloads carry only an allowlisted set of fields: event,
reason code, numeric metrics, probe names and a UTC timestamp. No account ids,
hosts, URLs, headers or message text. The wire POST is an injected callable
(core_os imports no network library, gate R12).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping

from ..transport.urlparts import split_url
from .probes import REQUIRED_PROBES

ALERT_URL_ENV = "CORE_OS_ALERT_URL"
EVENT = "GATEWAY_DEGRADED"
REASON_CODES = frozenset({"PROBE_FAILURES", "ERROR_RATIO", "LATENCY_SPIKE"})
METRIC_KEYS = frozenset({"error_ratio", "latency_ratio"})
SOURCE = "core-ops-engine watchdog"
Poster = Callable[[str, bytes, Mapping[str, str]], None]


@dataclass(frozen=True)
class AlertResult:
    posted: bool
    reason: str


def build_payload(reason: str, at: float, **metrics) -> dict:
    if reason not in REASON_CODES:
        raise ValueError("unknown reason code")
    clean: dict = {"event": EVENT, "reason": reason, "source": SOURCE,
                   "at": datetime.fromtimestamp(at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    for key in sorted(METRIC_KEYS & metrics.keys()):
        value = metrics[key]
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            clean[key] = value
    probes = metrics.get("failed_probes")
    if probes:
        clean["failed_probes"] = [p for p in probes if p in REQUIRED_PROBES]
    return clean


def format_ntfy(payload: Mapping) -> tuple[bytes, dict[str, str]]:
    """ntfy-style plain-text body plus Title / Priority / Tags headers."""
    body = f"{payload['event']}: {payload['reason']} at {payload['at']}"
    return body.encode("utf-8"), {"Title": "Gateway degraded", "Priority": "high", "Tags": "warning"}


def format_webhook(payload: Mapping) -> tuple[bytes, dict[str, str]]:
    return json.dumps(dict(payload), sort_keys=True).encode("utf-8"), {"Content-Type": "application/json"}


class AlertEmitter:
    def __init__(self, poster: Poster, *, env: Mapping[str, str] | None = None, style: str = "webhook") -> None:
        if style not in ("webhook", "ntfy"):
            raise ValueError("style must be webhook or ntfy")
        self._poster = poster
        self._env = os.environ if env is None else env
        self._style = style

    def emit_degraded(self, reason: str, *, at: float, **metrics) -> AlertResult:
        url = (self._env.get(ALERT_URL_ENV) or "").strip()
        if not url:
            return AlertResult(False, "ALERT_URL_UNSET")
        try:
            if split_url(url).scheme != "https":
                return AlertResult(False, "ALERT_URL_NOT_HTTPS")
        except ValueError:
            return AlertResult(False, "ALERT_URL_INVALID")
        payload = build_payload(reason, at, **metrics)
        body, headers = (format_ntfy if self._style == "ntfy" else format_webhook)(payload)
        try:
            self._poster(url, body, headers)
        except Exception as exc:  # noqa: BLE001 - alerting must never crash the watchdog
            return AlertResult(False, f"POST_FAILED:{type(exc).__name__}")
        return AlertResult(True, "POSTED")
