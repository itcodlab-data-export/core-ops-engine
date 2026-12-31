"""Scoped anti-DoS lockout for control-API logins, stored in Postgres (migration 005, auth_lockout_buckets).

Replaces the old per-address lockout that, behind one proxy, locked every operator out after 10 bad tokens.
- Failures are counted per (tenant_id, operator fingerprint) and per (tenant_id, trusted peer). Both keys are
  HMAC-SHA256 digests under CONTROL_API_LOCKOUT_KEY: no token and no address is stored.
- A request whose token is valid is never refused by a lockout, so a flood of bad tokens from attacker A cannot
  lock out operator B, even from the same address. Bad tokens from a locked bucket get 429 before any work.
- The peer is the TCP peer. X-Forwarded-For is read only when that peer is a listed trusted proxy, and then only
  its last hop that is not itself a trusted proxy; a spoofed header from anyone else is ignored.
- Any doubt (database down, bad config) refuses the request: 503, fail closed.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass
from typing import Any, Callable, ContextManager, Iterable, Mapping

PREFIX = "/api/"
MIN_KEY_BYTES = 32


@dataclass(frozen=True)
class LockoutPolicy:
    max_failures: int = 10
    window_s: int = 300

    def __post_init__(self) -> None:
        if self.max_failures < 1 or self.window_s < 1:
            raise ValueError("lockout policy must be positive")


UPSERT = """
INSERT INTO auth_lockout_buckets (bucket_kind, tenant_id, bucket_key, window_started_at, failures, locked_until)
VALUES (%(kind)s, %(tenant)s, %(key)s, now(), 1, CASE WHEN %(max)s <= 1 THEN now() + make_interval(secs => %(win)s) END)
ON CONFLICT (bucket_kind, tenant_id, bucket_key) DO UPDATE SET
    failures = CASE WHEN auth_lockout_buckets.window_started_at < now() - make_interval(secs => %(win)s)
                    THEN 1 ELSE auth_lockout_buckets.failures + 1 END,
    window_started_at = CASE WHEN auth_lockout_buckets.window_started_at < now() - make_interval(secs => %(win)s)
                             THEN now() ELSE auth_lockout_buckets.window_started_at END,
    locked_until = CASE WHEN (CASE WHEN auth_lockout_buckets.window_started_at < now() - make_interval(secs => %(win)s)
                                   THEN 1 ELSE auth_lockout_buckets.failures + 1 END) >= %(max)s
                        THEN now() + make_interval(secs => %(win)s) ELSE auth_lockout_buckets.locked_until END,
    updated_at = now()
"""
WAIT = """
SELECT COALESCE(MAX(CEIL(EXTRACT(EPOCH FROM locked_until - now()))), 0)::int AS wait
  FROM auth_lockout_buckets
 WHERE tenant_id = %s AND ((bucket_kind = 'operator' AND bucket_key = %s) OR (bucket_kind = 'peer' AND bucket_key = %s))
   AND locked_until > now()
"""


class PgLockoutStore:
    """`session` is a context manager factory giving a psycopg connection in a transaction (Database.session)."""

    def __init__(self, session: Callable[[], ContextManager[Any]], policy: LockoutPolicy | None = None) -> None:
        self._session, self.policy = session, policy or LockoutPolicy()

    def wait_s(self, tenant: str, operator_key: str, peer_key: str) -> int:
        with self._session() as conn:
            row = conn.execute(WAIT, (tenant, operator_key, peer_key)).fetchone()
        value = row["wait"] if isinstance(row, Mapping) else row[0]
        return max(0, int(value))

    def record_failure(self, tenant: str, operator_key: str, peer_key: str) -> None:
        with self._session() as conn:  # one transaction: both buckets or neither
            for kind, key in (("operator", operator_key), ("peer", peer_key)):
                conn.execute(UPSERT, {"kind": kind, "tenant": tenant, "key": key,
                                      "max": self.policy.max_failures, "win": self.policy.window_s})


def _ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


def trusted_peer(scope: Mapping[str, Any], trusted_proxies: frozenset[str]) -> str:
    client = scope.get("client")
    peer = _ip(str(client[0])) if client else None
    if peer is None:
        return "unknown"
    if peer not in trusted_proxies:
        return peer  # X-Forwarded-For from an untrusted peer is ignored
    raw = b",".join(v for k, v in scope.get("headers", []) if k.lower() == b"x-forwarded-for")
    hops = [_ip(h) for h in raw.decode("latin-1").split(",")] if raw else []
    for hop in reversed(hops):
        if hop is None:
            return peer  # malformed chain: count it against the proxy itself
        if hop not in trusted_proxies:
            return hop
    return peer


class AuthLockoutMiddleware:
    def __init__(self, app: Callable, *, store: PgLockoutStore, tenant_id: str, key: bytes,
                 is_valid_token: Callable[[str], bool], trusted_proxies: Iterable[str] = ()) -> None:
        if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
            raise ValueError("CONTROL_API_LOCKOUT_KEY needs 32+ bytes")
        self.app, self.store, self.tenant, self._key = app, store, tenant_id, key
        self._valid = is_valid_token
        self.trusted = frozenset(p for p in (_ip(x) for x in trusted_proxies) if p)

    def _mac(self, label: str, value: str) -> str:
        return hmac.new(self._key, f"{label}\x00{value}".encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()

    def keys(self, scope: Mapping[str, Any]) -> tuple[str, str, str]:
        header = next((v for k, v in scope.get("headers", []) if k.lower() == b"authorization"), b"")
        token = header.decode("latin-1").partition(" ")[2]
        return token, self._mac("operator", token), self._mac("peer", trusted_peer(scope, self.trusted))

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(PREFIX):
            await self.app(scope, receive, send)
            return
        try:
            token, operator_key, peer_key = self.keys(scope)
            wait = 0 if self._valid(token) else self.store.wait_s(self.tenant, operator_key, peer_key)
        except Exception:  # noqa: BLE001 - no lockout state = no decision = refuse
            await _answer(send, 503, "LOCKOUT_UNAVAILABLE")
            return
        if wait:
            await _answer(send, 429, "RATE_LIMITED", wait)
            return

        async def watch(message: dict) -> None:
            if message["type"] == "http.response.start" and message["status"] == 401:
                try:
                    self.store.record_failure(self.tenant, operator_key, peer_key)
                except Exception:  # noqa: BLE001 - the 401 still goes out; the next call fails closed if the DB is down
                    pass
            await send(message)
        await self.app(scope, receive, watch)


async def _answer(send: Callable, status: int, code: str, wait: int | None = None) -> None:
    body = json.dumps({"error": {"code": code, "fields": []}}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
               (b"cache-control", b"no-store")]
    if wait:
        headers.append((b"retry-after", str(wait).encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
