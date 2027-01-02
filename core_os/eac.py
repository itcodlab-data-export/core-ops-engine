"""EAC (Execution Authorization Coordinator) protocol.

The production EAC is the Cloudflare SQLite Durable Object in apps/eac-worker.
`decide` and `apply_sync` here are the reference semantics; both sides are
checked against contracts/eac_contract.json so they cannot drift.

Any transport error, non-200, timeout or malformed answer raises EACUnavailable,
and callers turn that into HOLD (fail closed).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Protocol

from . import eac_attest
from .errors import EACUnavailable
from .secret_broker import _register as register_secret

DEFAULT_MAX_LAG_MS = 120_000
VERDICTS = {"ALLOW", "DENY", "HOLD"}


@dataclass
class EACState:
    kill_switch: bool = False
    kill_switch_version: int = 0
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
    """Monotonic merge: version and watermark only move forward; suppression is add-only.

    The kill switch follows its own version, so an older push that arrives late changes nothing. Without a version
    (a sender from before it existed) ON always applies, OFF only while no versioned value is known.
    """
    wm = payload.get("watermark_ms")
    ver = payload.get("suppression_version")
    if not _is_int(wm) or not _is_int(ver):
        raise ValueError("watermark_ms and suppression_version must be integers")
    switch_ver = payload.get("kill_switch_version", 0)
    if not _is_int(switch_ver) or switch_ver < 0:
        raise ValueError("kill_switch_version must be an integer >= 0")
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
    on = payload.get("kill_switch")
    if isinstance(on, bool) and (switch_ver >= state.kill_switch_version or (on and switch_ver == 0)):
        state.kill_switch = on
        state.kill_switch_version = max(state.kill_switch_version, switch_ver)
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


class EACConfigError(EACUnavailable):
    """The EAC address, allowlist, token or key is missing or unsafe. No request is made."""


MAX_ANSWER_BYTES = 65_536
_ATTEST_HEADERS = ("x-eac-kid", "x-eac-issued-at", "x-eac-expires-at", "x-eac-signature")
MIN_ATTEST_KEY_LEN = 32
_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
_LOCAL_NAMES = ("localhost", "local", "internal", "intranet", "lan", "home", "corp", "private", "arpa")
_VISIBLE = re.compile(r"[\x21-\x7e]+")


def _public_host(host: str) -> bool:
    """A dotted DNS name, or a public IPv4 address in its one normal spelling. IPv6 literals are refused."""
    if _HOST.fullmatch(host):
        return host.rsplit(".", 1)[-1] not in _LOCAL_NAMES
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def _parse_base(url: str) -> tuple[str, str, bool]:
    """(base, origin, is_loopback). Raises on anything but https to a public host.

    One exception: plain http to the literal address 127.0.0.1, for a Worker running on this machine.
    """
    bad = EACConfigError("EAC address must be https://<public host>, without credentials, query or fragment")
    if not isinstance(url, str) or not _VISIBLE.fullmatch(url) or "\\" in url:
        raise bad
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = (parts.hostname or ""), parts.port
    except ValueError:
        raise bad from None
    if "@" in parts.netloc or "?" in url or "#" in url or port == 0:
        raise bad
    loopback = parts.scheme == "http" and host == "127.0.0.1"
    if not loopback and (parts.scheme != "https" or not _public_host(host)):
        raise bad
    default = 80 if loopback else 443
    origin = f"{parts.scheme}://{host}" + ("" if port in (None, default) else f":{port}")
    return origin + parts.path.rstrip("/"), origin, loopback


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib repeats the Authorization header at a redirect target. Refuse every redirect instead."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class HttpEACClient:
    """Talks to apps/eac-worker. Tokens and keys are never logged or repr'd.

    A remote EAC is asked only when all of this holds, else every call raises EACUnavailable (= HOLD):
    - https to a public host, and its origin is listed exactly in `allowed_origins` (EAC_ALLOWED_ORIGINS, comma separated);
    - the answer comes from that address itself: redirects are never followed, proxies from the environment are not used;
    - the answer carries an eac-attest-v2 signature (core_os/eac_attest.py) under a known key id: EAC_ATTEST_KID
      (default "k1") with EAC_ATTEST_KEY (32+ characters, not one of the tokens), or `attest_keys` {kid: key}.
      Unsigned, tampered, expired, clock-skewed or unknown-kid answers are refused.
    Plain http to 127.0.0.1 is refused too, unless `allow_loopback=True` (or EAC_ALLOW_LOOPBACK_TEST=1) opts in for
    a Worker on this machine in a local test. There answers are checked whenever a key is set.
    """

    def __init__(self, base_url: str, sync_token: str, revalidate_token: str, timeout_s: float = 2.0, *,
                 allowed_origins: Iterable[str] | None = None, attest_key: str | None = None,
                 attest_keys: Mapping[str, str] | None = None, tenant_id: str | None = None,
                 allow_loopback: bool | None = None, clock_ms: Callable[[], int] | None = None) -> None:
        opt_in = os.environ.get("EAC_ALLOW_LOOPBACK_TEST") == "1" if allow_loopback is None else allow_loopback is True
        self._base, self._origin, self._loopback = _parse_base(base_url)
        if self._loopback and not opt_in:
            raise EACConfigError("plain http to 127.0.0.1 is for local tests only (allow_loopback)")
        for token in (sync_token, revalidate_token):
            if not isinstance(token, str) or not _VISIBLE.fullmatch(token):
                raise EACConfigError("EAC token is empty or has characters that do not belong in a header")
        if attest_keys is None:
            key = os.environ.get("EAC_ATTEST_KEY", "") if attest_key is None else attest_key
            attest_keys = {os.environ.get("EAC_ATTEST_KID", "k1"): key} if key else {}
        for kid, key in attest_keys.items():
            if not isinstance(kid, str) or not eac_attest.KID.fullmatch(kid):
                raise EACConfigError("EAC_ATTEST_KID must be 1-32 letters, digits, '-' or '_'")
            if (not isinstance(key, str) or len(key) < MIN_ATTEST_KEY_LEN or not _VISIBLE.fullmatch(key)
                    or key in (sync_token, revalidate_token)):
                raise EACConfigError(f"EAC_ATTEST_KEY needs {MIN_ATTEST_KEY_LEN}+ visible characters and must differ from the tokens")
        tenant = os.environ.get("EAC_TENANT_ID", "default") if tenant_id is None else tenant_id
        if not isinstance(tenant, str) or not eac_attest.TENANT.fullmatch(tenant):
            raise EACConfigError("EAC tenant id is malformed")
        listed = os.environ.get("EAC_ALLOWED_ORIGINS", "").split(",") if allowed_origins is None else allowed_origins
        self._trusted = self._loopback or any(self._is_origin(entry) for entry in listed)
        self._sync_token, self._revalidate_token = sync_token, revalidate_token
        self._keys, self._tenant = dict(attest_keys), tenant
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._timeout = timeout_s
        for secret in (sync_token, revalidate_token, *self._keys.values()):
            if len(secret) >= 16:
                register_secret(secret)
        # Never send a call through a proxy from the environment: the token would go to the proxy too.
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))

    def _is_origin(self, entry: str) -> bool:
        try:
            base, origin, _ = _parse_base(entry.strip())
        except EACConfigError:
            return False
        return base == origin == self._origin

    def __repr__(self) -> str:
        return f"HttpEACClient(base_url={self._base!r}, tokens=[REDACTED])"

    def _exchange(self, req: urllib.request.Request) -> tuple[bytes, dict[str, str]] | str:
        """(raw answer, attestation headers), or why there is none. Never raises, so no exception carries a header."""
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                if resp.status != 200:
                    return f"HTTP {resp.status}"
                raw = resp.read(MAX_ANSWER_BYTES + 1)
                if len(raw) > MAX_ANSWER_BYTES:
                    return "answer too large"
                return raw, {k: resp.headers.get(k) or "" for k in _ATTEST_HEADERS}
        except urllib.error.HTTPError as exc:
            exc.close()
            return f"HTTP {exc.code}"
        except Exception as exc:  # noqa: BLE001 - whatever broke, there is no trustworthy answer
            return type(exc).__name__

    def _post(self, path: str, token: str, body: Mapping[str, Any]) -> dict[str, Any]:
        if not self._trusted:
            raise EACConfigError("EAC origin is not listed in EAC_ALLOWED_ORIGINS")
        if not self._keys and not self._loopback:
            raise EACConfigError("EAC_ATTEST_KEY is not configured")
        sent, nonce = json.dumps(body).encode(), secrets.token_hex(16)
        got = self._exchange(urllib.request.Request(self._base + path, data=sent, method="POST", headers={
            "content-type": "application/json", "authorization": f"Bearer {token}", "x-eac-nonce": nonce,
            "x-eac-tenant": self._tenant}))
        if isinstance(got, str):
            raise EACUnavailable(got)
        raw, headers = got
        data = _json_object(raw)
        if data is None:
            raise EACUnavailable("malformed answer")
        if self._keys:
            try:
                eac_attest.verify(eac_attest.read_headers(headers), self._keys, path=path, nonce=nonce,
                                  tenant=self._tenant, sent=sent, raw=raw, answer=data, now_ms=self._clock_ms())
            except eac_attest.AttestError as exc:
                raise EACUnavailable(str(exc)) from None
        return data

    def sync(self, payload: Mapping[str, Any]) -> None:
        data = self._post("/sync", self._sync_token, payload)
        if data.get("ok") is not True:
            raise EACUnavailable("sync not acknowledged")

    def revalidate(self, req: Mapping[str, Any]) -> dict[str, str]:
        return self._post("/revalidate", self._revalidate_token, req)  # type: ignore[return-value]


def _json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        data = json.loads(raw.decode())
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def verdict_of(answer: Any) -> tuple[str, str]:
    """Normalise an EAC answer. Anything unexpected is HOLD."""
    if not isinstance(answer, dict) or answer.get("verdict") not in VERDICTS:
        return "HOLD", "EAC_MALFORMED"
    return str(answer["verdict"]), str(answer.get("reason", ""))
