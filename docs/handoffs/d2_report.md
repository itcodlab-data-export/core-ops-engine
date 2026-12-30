# D2 handoff: CORE-017 ManagedHTTPClient + CORE-018 Gateway Health Watchdog

Branch `feat/d2-http-gateway-watchdog` from `origin/main`. Core engine. Scope: official API transport
and reliability watchdog only. No anti-detection, fingerprinting, IP/egress rotation or CAPTCHA logic.

## Files (exclusive paths only)
- `core_os/transport/`: `errors.py`, `egress.py`, `urlparts.py`, `models.py`, `retry.py`, `telemetry.py`,
  `client.py`, `registry.py`, `__init__.py`
- `core_os/watchdog/`: `probes.py`, `heartbeat.py`, `drain.py`, `breaker.py`, `alerts.py`, `__init__.py`
- `tests/transport_watchdog/`: `fakes.py`, 4 test modules (48 tests, 100% mocked, no network, no DB)
- Not touched: `STATE.md`, `CHANGELOG.md`, `pyproject.toml`, `.github/workflows/`, other workers' folders.

## CORE-017 ManagedHTTPClient
- `SessionRegistry`: one `ManagedHTTPClient` and one `Transport` instance per account id. Each client keeps its
  own headers and cookie jar; per-request headers never persist; nothing crosses accounts.
- Timeout: 15 s default and 15 s ceiling (`ValueError` above it).
- Egress: `validate_egress` fails closed with `EgressConfigError` on missing config, unknown mode, proxy without
  `http(s)://host:port`, embedded credentials, path/query, bad port. `direct` must be declared explicitly.
  One validated route per account; no rotation. `egress_from_env` reads `CORE_OS_EGRESS_MODE_<KEY>` /
  `CORE_OS_EGRESS_PROXY_<KEY>`.
- Retry: bounded exponential backoff (3 attempts, 0.5 s x2, cap 8 s, max 5 attempts) on 502/503/504,
  `TransportTimeout`, `TransportNetworkError` only. Exhausted -> `UpstreamUnavailableError`.
  401/403 -> `AuthError`, 429 -> `RateLimitError` (with `retry_after_s`) at once, zero retries.
  Any other status (incl. 500 / 4xx) is returned unchanged, not retried.
- Telemetry hook per attempt: account as 12-char SHA-256 ref, method, host+path (no query/fragment/userinfo),
  attempt, latency ms, status, outcome, redacted headers. Hook errors are swallowed.

## CORE-018 Gateway Health Watchdog
- `HeartbeatEvaluator`: 300 s interval, requires `GATEWAY_ALIVE` and `TAILSCALE_UP` probes (any object with
  `name` + `check()`); a crashing probe counts as down.
- `DrainCoordinator`: `track()` counts in-flight work and refuses new work while draining;
  `run_maintenance(fn, timeout_s)` runs `fn` only at `in_flight == 0`; bounded wait, on timeout raises
  `DrainTimeoutError`, does not run `fn`, and resumes normal admission.
- `GatewayBreaker`: trips to `GATEWAY_DEGRADED` (auto-pause + `on_pause` callback + one alert) on 3 consecutive
  failed heartbeats, error ratio >= 0.5 over a 50-request window (min 20), or mean latency >= 2x baseline.
  `resume()` only after a fully healthy heartbeat.
- `AlertEmitter`: URL only from env `CORE_OS_ALERT_URL`, https only; unset/invalid -> no post, no crash.
  Allowlisted payload (event, reason code, numeric metrics, known probe names, UTC time, source
  "core-ops-engine watchdog"). Webhook JSON or ntfy text + Title/Priority/Tags headers.

## Gate notes (for the integrator)
- Gate R12 forbids network imports (`urllib`, `http`, `socket`, ...) in `core_os/` except `eac.py`, and any
  `.send` attribute outside `upe.py`. So the wire layer is injected: `Transport.perform(...)` for HTTP and a
  `poster(url, body, headers)` callable for alerts. `urlparts.py` replaces `urllib.parse`.
- A real wire `Transport` adapter needs an owner decision on where it lives (e.g. a new `IMPORT_EXCEPTIONS`
  entry in `tools/check_pr_rules.py`, outside D2's paths). Not done here.
- Wiring into UPE / scheduler (telemetry -> `GatewayBreaker.record_request`, breaker pause -> HOLD) is left
  to the integration PR.

## Verification
- `python -m pytest tests/transport_watchdog/ -q`: 48 passed, 0 failed, 0 skipped, 0 xfailed (15 repeat runs
  stable). `tools/assert_clean_junit.py`: clean. `tools/check_pr_rules.py`: R1-R12 OK.
- Full suite not run locally (needs Postgres); CI not triggered (`[skip ci]` per quota lock).
- Every module under 150 lines (largest: `client.py`, 115). Zero secrets / PII / real domains
  (only `*.example.test`).
