"""Decides which cache entries need a new snapshot and signs that decision for the internal writer job.

There is no revalidate call: nothing here has a URL, and the cache worker answers /revalidate with 403. A refresh is a
new publish by the writer; an entry nobody refreshes simply expires.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from .errors import ManifestError, SnapshotError
from .snapshot_schema import KV_KEYS, Snapshot, canonical, parse_utc

MANIFEST_VERSION = 1
MIN_KEY_BYTES = 32
MANIFEST_LIFE_S = 120
MISSING, EXPIRED, DUE, FRESH = "MISSING", "EXPIRED", "DUE", "FRESH"
_FIELDS = {"version", "transport", "sequence", "issued_at_utc", "expires_at_utc", "actions"}


@dataclass(frozen=True)
class RefreshAction:
    route: str
    state: str
    min_generation: int  # the next snapshot must have at least this generation
    refresh_at_utc: str  # when the entry has to be refreshed; now or earlier for MISSING, EXPIRED and DUE

    @property
    def needed(self) -> bool:
        return self.state != FRESH


def _text(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def plan(current: Mapping[str, Snapshot | None], now: datetime, *, lead_fraction: float = 0.25) -> tuple[RefreshAction, ...]:
    """One action per route, always in the same order. An entry is due in the last quarter of its life."""
    if now.tzinfo is None:
        raise ValueError("now must have a time zone")
    if not 0 < lead_fraction < 1:
        raise ValueError("lead_fraction must be between 0 and 1")
    if set(current) - set(KV_KEYS):
        raise ValueError("unknown route")
    actions = []
    for route in KV_KEYS:
        snapshot = current.get(route)
        if snapshot is None:
            actions.append(RefreshAction(route, MISSING, 1, _text(now)))
            continue
        if snapshot.route != route:
            raise ValueError("snapshot is filed under the wrong route")
        born, life = parse_utc(snapshot.generated_at_utc), timedelta(seconds=snapshot.ttl_seconds)
        due = born + life * (1 - lead_fraction)
        state = EXPIRED if now >= born + life else DUE if now >= due else FRESH
        actions.append(RefreshAction(route, state, snapshot.generation_id + 1, _text(due)))
    return tuple(actions)


def _signature(body: Mapping[str, Any], key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise ManifestError(f"signing key must be at least {MIN_KEY_BYTES} bytes")
    return hmac.new(key, b"kv-refresh-manifest-v1\n" + canonical(body), hashlib.sha256).hexdigest()


def sign_manifest(actions: tuple[RefreshAction, ...], sequence: int, now: datetime, key: bytes) -> dict[str, Any]:
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ManifestError("sequence must be a positive integer")
    body = {
        "version": MANIFEST_VERSION, "transport": "internal", "sequence": sequence,
        "issued_at_utc": _text(now), "expires_at_utc": _text(now + timedelta(seconds=MANIFEST_LIFE_S)),
        "actions": [{"route": a.route, "state": a.state, "min_generation": a.min_generation} for a in actions if a.needed],
    }
    return {**body, "signature": _signature(body, key)}


def verify_manifest(manifest: Any, key: bytes, now: datetime, last_sequence: int) -> list[dict[str, Any]]:
    """The actions, if the manifest is authentic, current and newer than the last one used."""
    if not isinstance(manifest, dict) or set(manifest) != _FIELDS | {"signature"}:
        raise ManifestError("wrong fields")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    given = manifest["signature"]
    try:
        expected = _signature(body, key)
    except (TypeError, ValueError):
        raise ManifestError("not valid JSON data") from None
    if not isinstance(given, str) or not hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode()):
        raise ManifestError("bad signature")
    if body["version"] != MANIFEST_VERSION or body["transport"] != "internal":
        raise ManifestError("unsupported manifest")
    try:
        issued, expires = parse_utc(body["issued_at_utc"]), parse_utc(body["expires_at_utc"])
    except SnapshotError:
        raise ManifestError("bad time") from None
    if not issued - timedelta(seconds=60) <= now < expires:
        raise ManifestError("not current")
    if body["sequence"] <= last_sequence:
        raise ManifestError("replayed")
    return body["actions"]
