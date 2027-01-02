"""ManagedHTTPClient (CORE-017): one isolated client per official API account.

- Own header set and own cookie jar per account; nothing is shared across accounts.
- Strict 15 s default timeout (ceiling 15 s).
- Egress validated at construction: EgressConfigError, no unconfigured direct fallback.
- Targets: https to a public host on the account allowlist only (target_guard.py); otherwise nothing is sent.
- Bounded exponential backoff on 502 / 503 / 504 / timeout / network error only.
- 401 / 403 -> AuthError and 429 -> RateLimitError at once: zero retries.
- Telemetry per attempt with redacted headers.
"""
from __future__ import annotations

import time
from typing import Callable, Iterable, Mapping

from .egress import EgressConfig, validate_egress
from .errors import AuthError, RateLimitError, TransportNetworkError, TransportTimeout, UpstreamUnavailableError
from .models import DEFAULT_TIMEOUT_S, HTTPRequest, HTTPResponse, Transport, check_timeout
from .retry import RetryPolicy
from .target_guard import check_headers, check_target, normalise_allowlist
from .telemetry import TelemetryEvent, TelemetryHook, account_ref, emit, redact_headers, safe_target


class ManagedHTTPClient:
    def __init__(self, account_id: str, *, transport: Transport, egress: EgressConfig | None,
                 retry: RetryPolicy | None = None, timeout_s: float = DEFAULT_TIMEOUT_S,
                 base_headers: Mapping[str, str] | None = None, telemetry: TelemetryHook | None = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 allowed_origins: Iterable[str] | None = None) -> None:
        if not account_id:
            raise ValueError("account_id required")
        self.account_id = account_id
        self.egress = validate_egress(egress)
        self.timeout_s = check_timeout(timeout_s)
        self.retry = retry or RetryPolicy()
        self._transport = transport
        self._headers: dict[str, str] = dict(base_headers or {})
        self._cookies: dict[str, str] = {}
        self._telemetry = telemetry
        self._clock = clock
        self._sleep = sleep
        self._ref = account_ref(account_id)
        self._allowlist = normalise_allowlist(allowed_origins)  # empty = every request refused

    @property
    def cookies(self) -> dict[str, str]:
        return dict(self._cookies)

    @property
    def headers(self) -> dict[str, str]:
        return dict(self._headers)

    def request(self, method: str, url: str, *, headers: Mapping[str, str] | None = None,
                body: bytes | None = None) -> HTTPResponse:
        check_target(url, self._allowlist)  # before any header is built: a refused URL never sees a token
        merged = {**self._headers, **(headers or {})}
        if self._cookies:
            merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(self._cookies.items()))
        check_headers(method, merged)
        req = HTTPRequest(method.upper(), url, merged, body)
        last = "none"
        for attempt in range(1, self.retry.max_attempts + 1):
            start = self._clock()
            try:
                resp = self._transport.perform(req, timeout_s=self.timeout_s, egress=self.egress)
            except (TransportTimeout, TransportNetworkError) as exc:
                last = "timeout" if isinstance(exc, TransportTimeout) else "network"
                self._emit(req, attempt, start, None, last, {})
                self._backoff(attempt)
                continue
            self._store_cookies(resp)
            outcome = self._classify(resp.status)
            self._emit(req, attempt, start, resp.status, outcome, resp.headers)
            if outcome == "auth":
                raise AuthError(resp.status)
            if outcome == "rate_limited":
                raise RateLimitError(_retry_after(resp))
            if outcome == "transient":
                last = f"http_{resp.status}"
                self._backoff(attempt)
                continue
            return resp
        raise UpstreamUnavailableError(self.retry.max_attempts, last)

    def _classify(self, status: int) -> str:
        if status in (401, 403):
            return "auth"
        if status == 429:
            return "rate_limited"
        if self.retry.should_retry_status(status):
            return "transient"
        return "ok" if status < 400 else "client_or_server_error"

    def _backoff(self, attempt: int) -> None:
        if attempt < self.retry.max_attempts:
            self._sleep(self.retry.delay_s(attempt))

    def _store_cookies(self, resp: HTTPResponse) -> None:
        for name, value in resp.headers.items():
            if name.lower() != "set-cookie":
                continue
            for item in value.split("\n"):
                pair = item.split(";", 1)[0].strip()
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    self._cookies[k.strip()] = v.strip()

    def _emit(self, req: HTTPRequest, attempt: int, start: float, status: int | None, outcome: str,
              resp_headers: Mapping[str, str]) -> None:
        latency_ms = round((self._clock() - start) * 1000.0, 3)
        emit(self._telemetry, TelemetryEvent(self._ref, req.method, safe_target(req.url), attempt, latency_ms,
                                             status, outcome, redact_headers(req.headers),
                                             redact_headers(resp_headers)))


def _retry_after(resp: HTTPResponse) -> float | None:
    raw = resp.header("Retry-After")
    try:
        return float(raw) if raw is not None else None
    except ValueError:
        return None
