"""Versioned envelope for the three routes of apps/kv-cache-worker.

The worker returns the stored JSON object as it is, so the envelope is what the dashboard reads. The digest covers
every other field: changing any of them breaks it.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from .errors import SnapshotError

SCHEMA_VERSION = 1
MAX_BYTES = 64 * 1024
MIN_TTL_S, MAX_TTL_S = 60, 600  # KV refuses an expiry below 60 s; the UI cache must stay short-lived
MAX_GENERATION = 2**53 - 1  # largest integer JavaScript reads exactly
MAX_DEPTH = 12

KV_KEYS = {"overview": "ui:overview", "gates": "ui:gates", "ops": "ui:ops"}  # same keys as the worker's ROUTES
# Top-level fields of the control plane API answer (api/models). Unknown or missing fields are refused.
_FIELDS: dict[str, dict[str, type]] = {
    "overview": {"kill_switch": dict, "neon": dict, "eac": dict, "gateway": dict, "channels": dict, "kv_cache": dict,
                 "generated_at": str},  # summary and metrics
    "gates": {"gates": list, "rate_limits": dict, "safety_guard": dict, "deliverability": list, "rollout": list,
              "channels": list},  # health and status
    "ops": {"backups": list, "dev_ledger": list, "suppression": dict, "a10_inbound": list},  # feed and telemetry
}
_ENVELOPE = {"schema_version", "route", "generation_id", "generated_at_utc", "ttl_seconds", "data", "digest"}
_UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _whole(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _check_json(value: Any, where: str = "data", depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise SnapshotError("TOO_DEEP")
    if isinstance(value, dict):
        for n, (key, child) in enumerate(value.items()):
            if not isinstance(key, str):
                raise SnapshotError("KEY_TYPE", f"{where}.<key {n}>")
            _check_json(child, f"{where}.<key {n}>", depth + 1)
    elif isinstance(value, list):
        for n, child in enumerate(value):
            _check_json(child, f"{where}[{n}]", depth + 1)
    elif not (value is None or isinstance(value, (str, bool, int)) or (isinstance(value, float) and math.isfinite(value))):
        raise SnapshotError("VALUE_TYPE", where)


def parse_utc(text: Any) -> datetime:
    if not isinstance(text, str) or not _UTC.fullmatch(text):
        raise SnapshotError("GENERATED_AT_INVALID")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise SnapshotError("GENERATED_AT_INVALID") from None


@dataclass(frozen=True)
class Snapshot:
    route: str
    generation_id: int
    generated_at_utc: str
    ttl_seconds: int
    data: Mapping[str, Any]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.route, str) or self.route not in _FIELDS:
            raise SnapshotError("ROUTE_UNKNOWN")
        if not _whole(self.schema_version, SCHEMA_VERSION, SCHEMA_VERSION):
            raise SnapshotError("SCHEMA_VERSION_UNSUPPORTED")
        if not _whole(self.generation_id, 1, MAX_GENERATION):
            raise SnapshotError("GENERATION_INVALID")
        if not _whole(self.ttl_seconds, MIN_TTL_S, MAX_TTL_S):
            raise SnapshotError("TTL_OUT_OF_RANGE")
        parse_utc(self.generated_at_utc)
        fields = _FIELDS[self.route]
        if not isinstance(self.data, dict) or set(self.data) != set(fields):
            raise SnapshotError("FIELDS_MISMATCH", self.route)
        for name, kind in fields.items():
            if not isinstance(self.data[name], kind):
                raise SnapshotError("FIELD_TYPE", name)
        _check_json(self.data)
        self.encode()

    @property
    def key(self) -> str:
        return KV_KEYS[self.route]

    def body(self) -> dict[str, Any]:
        return {"schema_version": self.schema_version, "route": self.route, "generation_id": self.generation_id,
                "generated_at_utc": self.generated_at_utc, "ttl_seconds": self.ttl_seconds, "data": self.data}

    def digest(self) -> str:
        return hashlib.sha256(canonical(self.body())).hexdigest()

    def encode(self) -> bytes:
        try:
            raw = canonical({**self.body(), "digest": self.digest()})
        except UnicodeEncodeError:  # lone surrogate
            raise SnapshotError("TEXT_INVALID") from None
        if len(raw) > MAX_BYTES:
            raise SnapshotError("TOO_LARGE")
        return raw


def decode(raw: bytes) -> Snapshot:
    """Read a stored value back. Raises SnapshotError unless it is intact and complete."""
    if len(raw) > MAX_BYTES:
        raise SnapshotError("TOO_LARGE")
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        raise SnapshotError("NOT_JSON") from None
    if not isinstance(doc, dict) or set(doc) != _ENVELOPE:
        raise SnapshotError("ENVELOPE_MISMATCH")
    digest = doc.pop("digest")
    snapshot = Snapshot(**doc)
    if digest != snapshot.digest():
        raise SnapshotError("DIGEST_MISMATCH")
    return snapshot
