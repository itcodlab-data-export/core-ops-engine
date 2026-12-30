"""EAC (Execution Authorization Coordinator) protocol.

The production EAC is the Cloudflare SQLite Durable Object in apps/eac-worker.
`decide` and `apply_sync` here are the reference semantics; both sides are
checked against contracts/eac_contract.json so they cannot drift.

Any transport error, non-200, timeout or malformed answer raises EACUnavailable,
and callers turn that into HOLD (fail closed).
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from .errors import EACUnavailable

DEFAULT_MAX_LAG_MS = 120_000
VERDICTS = {"ALLOW", "DENY", "HOLD"}


@dataclass
class EACState:
    kill_switch: bool = False
    watermark_ms: int | None = None
    suppression_version: int = 0
    suppressed: set[str] = field(default_factory=set)
    locks: dict[str, dict[str, Any]] = field(default_factory=dict)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def decide(state: EACState, req: Mapping[str, Any], now_ms: int,
           max_lag_ms: int = DEFAULT_MAX_LAG_MS) -> dict[str, str]:
    for key in ("job_id", "prospect_key", "contact_hmac"):
        if not isinstance(req.get(key), str) or not req.get(key):
            return {"verdict": "DENY", "reason": "BAD_REQUEST"}
    if not _is_int(req.get("fencing_token")) or not _is_int(req.get("suppression_version")):
        return {"verdict": "DENY", "reason": "BAD_REQUEST"}
    if state.kill_switch:
        return {"verdict": "DENY", "reason": "KILL_SWITCH"}
    if state.watermark_ms is None:
        return {"verdict": "HOLD", "reason": "NO_WATERMARK"}
    if now_ms - state.watermark_ms > max_lag_ms:
        return {"verdict": "HOLD", "reason": "STALE_WATERMARK"}
    if req["contact_hmac"] in state.suppressed:
        return {"verdict": "DENY", "reason": "SUPPRESSED"}
    if req["suppression_version"] != state.suppression_version:
        return {"verdict": "HOLD", "reason": "VERSION_MISMATCH"}
    lock = state.locks.get(req["prospect_key"])
    if lock is None or lock["job_id"] != req["job_id"] or lock["expires_at_ms"] <= now_ms:
        return {"verdict": "HOLD", "reason": "NO_LOCK"}
    if lock["fencing_token"] != req["fencing_token"]:
        return {"verdict": "DENY", "reason": "STALE_FENCE"}
    return {"verdict": "ALLOW", "reason": "OK"}


def apply_sync(state: EACState, payload: Mapping[str, Any]) -> None:
    """Monotonic merge: version and watermark only move forward; suppression is add-only."""
    wm = payload.get("watermark_ms")
    ver = payload.get("suppression_version")
    if not _is_int(wm) or not _is_int(ver):
        raise ValueError("watermark_ms and suppression_version must be integers")
    for h in payload.get("suppress", []):
        if not isinstance(h, str) or not h:
            raise ValueError("bad contact_hmac")
        state.suppressed.add(h)
    for lk in payload.get("locks_upsert", []):
        cur = state.locks.get(lk["prospect_key"])
        if cur and cur["job_id"] == lk["job_id"] and cur["fencing_token"] > lk["fencing_token"]:
            continue  # never move a job's fence backwards
        state.locks[lk["prospect_key"]] = {"job_id": lk["job_id"],
                                           "fencing_token": int(lk["fencing_token"]),
                                           "expires_at_ms": int(lk["expires_at_ms"])}
    for rel in payload.get("locks_release", []):
        cur = state.locks.get(rel["prospect_key"])
        if cur and cur["job_id"] == rel["job_id"]:
            del state.locks[rel["prospect_key"]]
    if isinstance(payload.get("kill_switch"), bool):
        state.kill_switch = payload["kill_switch"]
    state.suppression_version = max(state.suppression_version, ver)
    state.watermark_ms = wm if state.watermark_ms is None else max(state.watermark_ms, wm)


class EACClient(Protocol):
    def sync(self, payload: Mapping[str, Any]) -> None: ...
    def revalidate(self, req: Mapping[str, Any]) -> dict[str, str]: ...


class InMemoryEAC:
    """Reference EAC for tests and local runs, with fault injection."""

    def __init__(self, clock_ms: Callable[[], int] | None = None,
                 max_lag_ms: int = DEFAULT_MAX_LAG_MS) -> None:
        self.state = EACState()
        self.clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self.max_lag_ms = max_lag_ms
        self.fault: str | None = None  # None | "unreachable" | "error500" | "garbage"
        self.sync_calls = 0
        self.revalidate_calls = 0
        self._lock = threading.Lock()  # single-threaded like a Durable Object

    def _maybe_fail(self) -> None:
        if self.fault == "unreachable":
            raise EACUnavailable("connection refused")
        if self.fault == "error500":
            raise EACUnavailable("HTTP 500")

    def sync(self, payload: Mapping[str, Any]) -> None:
        with self._lock:
            self._maybe_fail()
            self.sync_calls += 1
            apply_sync(self.state, payload)

    def revalidate(self, req: Mapping[str, Any]) -> dict[str, str]:
        with self._lock:
            self._maybe_fail()
            self.revalidate_calls += 1
            if self.fault == "garbage":
                return {"verdict": "MAYBE"}  # type: ignore[dict-item]
            return decide(self.state, req, self.clock_ms(), self.max_lag_ms)


class HttpEACClient:
    """Talks to apps/eac-worker. Tokens come from env; never logged or repr'd."""

    def __init__(self, base_url: str, sync_token: str, revalidate_token: str,
                 timeout_s: float = 2.0) -> None:
        self._base = base_url.rstrip("/")
        self._sync_token = sync_token
        self._revalidate_token = revalidate_token
        self._timeout = timeout_s

    def __repr__(self) -> str:
        return f"HttpEACClient(base_url={self._base!r}, tokens=[REDACTED])"

    def _post(self, path: str, token: str, body: Mapping[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            self._base + path, data=json.dumps(body).encode(), method="POST",
            headers={"content-type": "application/json", "authorization": f"Bearer {token}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                if resp.status != 200:
                    raise EACUnavailable(f"HTTP {resp.status}")
                data = json.loads(resp.read().decode())
        except EACUnavailable:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise EACUnavailable(type(exc).__name__) from None
        if not isinstance(data, dict):
            raise EACUnavailable("malformed answer")
        return data

    def sync(self, payload: Mapping[str, Any]) -> None:
        data = self._post("/sync", self._sync_token, payload)
        if data.get("ok") is not True:
            raise EACUnavailable("sync not acknowledged")

    def revalidate(self, req: Mapping[str, Any]) -> dict[str, str]:
        return self._post("/revalidate", self._revalidate_token, req)  # type: ignore[return-value]


def verdict_of(answer: Any) -> tuple[str, str]:
    """Normalise an EAC answer. Anything unexpected is HOLD."""
    if not isinstance(answer, dict) or answer.get("verdict") not in VERDICTS:
        return "HOLD", "EAC_MALFORMED"
    return str(answer["verdict"]), str(answer.get("reason", ""))
