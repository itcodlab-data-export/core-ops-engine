# AUDIT-1: micro-level full-system audit (code, wiring, DB, security, env contract)

Branch `audit/p1-micro-system-audit`, stacked on PR #2 (`feat/master-shift-wave2-ultra-p0-integration`).
PR #1 and PR #2 were both still open, so neither was merged; this branch targets PR #2's branch.
Every finding below is proven by a command or test; every fix has a regression test that failed before it.

## Findings and fixes

| # | Sev | Finding (evidence) | Fix | Lock |
|---|-----|--------------------|-----|------|
| 1 | P1 | HITL approvals port (`control_bridge/worker_adapters.HitlApprovals`) was not tenant-bound: with a raw `HitlGate` it listed every tenant's tickets and approved another tenant's ticket (reproduced: 2 tickets visible, tenant-b ticket APPROVED by the tenant-a port). The D3 check in `HitlGate` never reached the API. | Port takes a required `tenant_id`; list filters, every action passes `tenant_id`; another tenant's ticket = 404 `TICKET_NOT_FOUND`. | `tests/audit_p1/test_hitl_tenant_port.py` |
| 2 | P1 | Engine sessions (`core_os.db.Database`, used by the queue, UPE, reaper, migrations, DR) had no `statement_timeout` (`SHOW statement_timeout` = `0`): one stuck statement or lock wait pins a Neon connection and its compute forever. | Transaction-local `statement_timeout` 15 s (same bound as `connection_pool`), validated 1..600000 ms. `session(snapshot=True)` gives backups REPEATABLE READ, READ ONLY with the 10 min bound (replaces the raw `SET TRANSACTION` in `backup_vault/sources.py`). | `tests/audit_p1/test_db_session_limits.py` |
| 3 | P1 | Go-live doc drift: STATE.md told the owner to set `CORE_OS_DB_DSN`, `CORE_OS_EAC_URL`, `INBOUND_SIGNING_KEY`, `CORE_OS_POLICY_PATH`, but those are read only by `core_os/config.py`, which no runtime entry point imports. The live wiring (`wiring/config_loader`, control API) reads `NEON_DSN` and `EAC_WORKER_URL`; following STATE.md, every process refuses to start (fail closed, but a cutover blocker). | STATE.md now points at the contract table below. | `tests/audit_p1/test_env_contract.py` (code and table must match both ways) |
| 4 | P2 | Key version 1 had two names: wiring, the old broker and the backup templates use `ROOT_MASTER_KEY_V1`; the HKDF broker (`secrets_broker`) read only `ROOT_MASTER_KEY` and ignored `_V1`. | HKDF broker reads `ROOT_MASTER_KEY_V1` or `ROOT_MASTER_KEY`; both set and different = `SecretsBrokerError`. | `tests/audit_p1/test_env_name_parity.py` |
| 5 | P2 | `create_control_app(env)` built its EAC client from `env` for URL and tokens but from `os.environ` for attest key, kid, allowed origins, tenant and loopback opt-in. | `api_bridge.eac_client_from(source)`: every EAC value from the same env. | `tests/audit_p1/test_env_name_parity.py` |
| 6 | P2 | `test_forged_replayed_or_altered_allow_is_refused[issued +120 s]` took `now` at collection: once the suite runs past 2 minutes the "future" answer is no longer in the future, so the case stopped testing skew and failed the local full run. | `("now", offset)` is resolved at run time. | same test |
| 7 | P2 (doc) | The database has three names by component: `NEON_DSN` (engine wiring, control API), `CORE_OS_DSN` (backup and heartbeat cron templates), `CORE_OS_DB_DSN` (legacy `config.py`, no caller). | Not renamed (no speculative refactor); the contract says to give `NEON_DSN` and `CORE_OS_DSN` the same value. | contract test |

P0 found: 0. P1 found and fixed: 3. P2 found: 4 (3 fixed in code, 1 documented).

## Tracks: what was checked

1. Wiring and drift: AST scan of every env read; cross-checked ports (HITL, EAC, lockout, pause gate); CLI -> API
   tenant comes from the server (`CONTROL_TENANT_ID`), HITL now tenant-bound (finding 1). R12 no-network ruling
   intact: `check_pr_rules.py` R1-R12 OK, network imports only in the 3 reviewed files. Readiness packs of the old
   repository after PR #34 (D1/D4/D5 readiness, `d5_tenant_*` tables) are not part of this repository; no code here
   references `d5_tenant_*` or a single-writer table, so nothing is missing at runtime. The old repository was not
   read (out of scope). Known leftovers rechecked: `compliance/` is a package (no stray `compliance.py`), no real
   domain or name in CLAUDE.md, no hard-coded secret fixture in `tests/test_core006_secrets.py`, the C5 SQL
   allow-list test passes with the current modules.
2. Database: migrations `001..005` sequential, 0 collisions; 3x apply leaves columns, indexes, constraints,
   triggers, policies, RLS flags and checksums identical (NO_DRIFT); a failing file rolls back fully. 32 workers on
   PostgreSQL 16 with the default `max_connections=100`: peak backends <= 32, every job sent once, 0 errors.
   `connect_timeout` 10 s everywhere, `statement_timeout` now on both session types. RLS isolation and the Neon CU
   guard (hourly 15.6 CU/mo PASS, 10-minute schedule 111.6 CU/mo HARD_BLOCK) pass their existing suites.
3. State machine: fencing storm (16 generations, 1 send), one permit x 16 threads (1 send), reaper race, UNKNOWN ->
   RECONCILIATION_REQUIRED with 0 blind retries: existing suites pass. New: kill switch flipped ON after 32 permits
   -> 32 x HOLD `EAC:KILL_SWITCH_ON`, 0 sends. EAC attestation (missing, wrong, expired, tampered, unknown kid,
   redirected) -> HOLD in Python and in the live Worker round-trip (8/8). KV worker has no authorization binding (R8).
4. Security: 33 SSRF payloads (metadata IP, IPv4-mapped IPv6, RFC 1918, CGNAT, octal / integer / short IPv4,
   local TLDs, userinfo tricks, CRLF, NUL, backslash, other schemes) refused by the target guard and the EAC client;
   CLI refuses plain http off host; backup offload https only; all three stdlib clients ignore proxies and refuse
   redirects. 1,000 bad logins for operator A: A locked after 10, operator B and admin still 200 from the same and
   another address, lockout table <= 11 rows. Leak scan of tracked files: no personal name, private repo, real
   domain or key. Limit (by design, R12): `core_os` does not resolve DNS, so a public name that resolves to a
   private address is stopped only by the exact-origin allowlist and TLS.
5. Env contract: table below, locked by `tests/audit_p1/test_env_contract.py`.
6. Dashboard: route contract, UNKNOWN / STALE for missing telemetry and 0 console / hydration errors are covered by
   the dashboard vitest suite, the telemetry signal suites and the Playwright pack (desktop 1440x900 + mobile
   375x812 + live smoke). Playwright ran in CI only: the browser download is not reachable from the audit sandbox.
7. Out-of-scope code: none found. The 14-day mail ramp (`shield_ramp_14d`, pinned ceilings) is a protective
   send-volume cap, not the declined warm-up / spintax / anti-detection scope.

## Go-Live env-var contract (names only, no values)

Required = the component refuses to start or refuses every call without it. `<N>` / `<KEY>` / `<PART>` = family.

| Name | Component | Required | If unset or bad |
|------|-----------|----------|-----------------|
| `NEON_DSN` | engine wiring, control API | yes | no start (sslmode must be require / verify-ca / verify-full) |
| `CONTROL_TENANT_ID` | control API | yes | no start `CONTROL_TENANT_NOT_CONFIGURED` |
| `CONTROL_API_TOKEN` | control API, CLI, e2e | yes | every call 403 `AUTH_NOT_CONFIGURED`; CLI exit 3 |
| `CONTROL_API_TOKEN_OPERATOR` | control API | optional | role absent; a weak or duplicate value disables all auth |
| `CONTROL_API_TOKEN_AUDITOR` | control API, contract doctor | optional | role absent; same rule |
| `CONTROL_API_LOCKOUT_KEY` | control API | yes | no start `LOCKOUT_KEY_NOT_CONFIGURED` (32+ bytes) |
| `CONTROL_API_TRUSTED_PROXIES` | control API | optional | X-Forwarded-For ignored, TCP peer counted |
| `CONTROL_API_URL` | operator CLI, live smoke | yes | exit 3 (https to a public host; loopback / tailnet only with the opt-in below) |
| `CONTROL_API_ALLOW_PRIVATE` | operator CLI, live smoke | optional | only `1` counts; otherwise loopback and tailnet targets are refused |
| `CONTROL_REVIEW_TOKEN` | operator CLI approve | for approve | approve refused |
| `NEXT_PUBLIC_CONTROL_API_URL` | dashboard build | yes | dashboard cannot reach the API |
| `EAC_WORKER_URL` | engine wiring, control API | yes (engine) | engine no start; API: no EAC client, sync shows not connected |
| `EAC_SYNC_TOKEN` | EAC client + Worker | yes | engine no start; Worker refuses /sync |
| `EAC_REVALIDATE_TOKEN` | EAC client + Worker | yes | engine no start; Worker refuses /revalidate; must differ from sync token |
| `EAC_ATTEST_KEY` | EAC client + Worker | yes | client: every call HOLD; Worker: 503 -> HOLD (32+ chars) |
| `EAC_ATTEST_KID` | EAC client + Worker | optional | default k1; must match on both sides |
| `EAC_ALLOWED_ORIGINS` | EAC client | yes | every call HOLD (origin not listed) |
| `EAC_TENANT_ID` | EAC client | optional | default `default`; signed into every answer |
| `EAC_ALLOW_LOOPBACK_TEST` | EAC client (tests) | never in prod | plain http to 127.0.0.1 refused |
| `EAC` | EAC Worker (Durable Object binding) | yes | Worker cannot run |
| `MAX_LAG_MS` | EAC Worker var | optional | default lag limit |
| `UI_CACHE` | KV Worker binding | yes | KV Worker cannot run (read-only cache, no authority) |
| `KV_NAMESPACE_ID` | KV deploy script | yes | deploy blocked |
| `ROOT_MASTER_KEY_V<N>` | engine wiring, secret brokers, backup check | yes (V1) | no start; 32+ bytes, each version distinct |
| `ROOT_MASTER_KEY` | HKDF broker (old name of V1) | optional | ignored when `ROOT_MASTER_KEY_V1` is set; both and different = error |
| `BACKUP_MASTER_KEY` | engine wiring, backup, brokers | yes | no start / no backup; must differ from every root key |
| `WEBHOOK_HMAC_SECRET` | engine wiring | yes | no start |
| `ERASURE_HMAC_KEY` | engine wiring, erasure ledger | yes | no start / erasure refused |
| `CORE_OS_ALERT_URL` | engine wiring, watchdog | yes | no start (https) |
| `ADAPTER_ENDPOINTS` | engine wiring | yes | no start (name=https pairs) |
| `CORE_OS_MONTHLY_BUDGET_INR` | preflight | optional | must be 0 or unset, else preflight FAIL |
| `EXPECTED_SAFETY_GUARD_SHA256` | heartbeat preflight | yes | preflight FAIL |
| `ML_HASH_SALT` | ML warehouse | for that module | nothing built (32+) |
| `A10_WEBHOOK_SECRET` | inbound web adapter | for that adapter | adapter refuses |
| `CORE_OS_EGRESS_MODE_<KEY>` | ManagedHTTPClient per account | yes | EgressConfigError, nothing sent |
| `CORE_OS_EGRESS_PROXY_<KEY>` | ManagedHTTPClient per account | proxy mode only | EgressConfigError |
| `MAIL_ENGINE_<PART>` | mail adapter (BASE_URL, TOKEN) | for that adapter | AdapterConfigError (https) |
| `ANALYTICS_<PART>` | analytics adapter (BASE_URL, TOKEN) | for that adapter | AdapterConfigError |
| `MEDIA_ENGINE_<PART>` | media adapter (BASE_URL, TOKEN) | for that adapter | AdapterConfigError |
| `SIGNAL_<PART>` | signal adapter (BASE_URL, TOKEN) | for that adapter | AdapterConfigError |
| `DATABASE_URL` | `tools/live_smoke.py` only | for live smoke | smoke reports SANDBOX / INCOMPLETE; same value as `NEON_DSN` |
| `CORE_OS_DSN` | backup + heartbeat cron jobs | yes (DR) | job stops; same value as `NEON_DSN` |
| `R2_ACCOUNT_ID` | DR storage | R2 mode | mode selector falls back / refuses |
| `R2_BUCKET` | DR storage, digest | R2 mode | same |
| `R2_ACCESS_KEY_ID` | DR storage | R2 mode | same |
| `R2_SECRET_ACCESS_KEY` | DR storage | R2 mode | same |
| `GDRIVE_SERVICE_ACCOUNT_JSON` | DR storage | Drive mode | same |
| `GDRIVE_SLOT_<N>_FILE_ID` | DR storage (N = 1..4) | Drive mode | same |
| `BACKUP_SINK` | backup vault | yes | BackupError (local / r2 / drive) |
| `BACKUP_LOCAL_DIR` | backup vault | sink local | BackupError |
| `BACKUP_R2_BUCKET` | backup vault | sink r2 | BackupError |
| `BACKUP_DRIVE_FOLDER_ID` | backup vault | sink drive | BackupError |
| `NTFY_TOPIC_URL` | heartbeat | yes (alerts) | StorageConfigError (https topic) |
| `CU_USED_HOURS` | heartbeat digest | optional | reported as unknown |
| `LAST_COMMIT_EPOCH` | heartbeat digest | optional | reported as unknown |
| `REPO_LABEL` | heartbeat digest | optional | unlabelled |
| `SHIFT_DENY_TERMS` | release / pre-shift audit | optional | name scan uses the deny file only |
| `CORE_OS_DB_DSN` | legacy `core_os/config.py` (no runtime caller) | no | not read by live processes |
| `CORE_OS_EAC_URL` | legacy `core_os/config.py` | no | same |
| `CORE_OS_POLICY_PATH` | legacy `core_os/config.py` | no | same |
| `INBOUND_SIGNING_KEY` | legacy `core_os/config.py` | no | same |
| `PYTHONHTTPSVERIFY` | sandbox TLS guard | must not be 0 | runtime refused |
| `NODE_TLS_REJECT_UNAUTHORIZED` | sandbox TLS guard | must not be 0 | runtime refused |
| `GIT_SSL_NO_VERIFY` | sandbox TLS guard | must be unset | runtime refused |
| `CURL_CA_BUNDLE` | sandbox TLS guard | must not be empty | runtime refused |
| `REQUESTS_CA_BUNDLE` | sandbox TLS guard | must not be empty | runtime refused |
| `CORE_OS_TEST_DSN` | tests only | CI | local default |
| `HYGIENE_PUBLIC_STRICT` | hygiene gate, CI | CI | strict mode off |
| `E2E_BRIDGE_DSN` | e2e harness | e2e | harness default |
| `E2E_API_MODE` | e2e harness | e2e | harness default |
| `E2E_PYTHON` | e2e harness | e2e | python3 |
| `E2E_BASE_URL` | e2e harness | e2e | local dashboard |
| `E2E_API_DIR` | e2e harness | e2e | repo default |
| `E2E_DASHBOARD_DIR` | e2e harness | e2e | repo default |
| `PORT` | e2e harness | e2e | default port |

## Fresh verification

Run on the final code (PostgreSQL 16.16, default max_connections=100; Node 22):

| Suite | Result |
|-------|--------|
| pytest, full (real Postgres, incl. 32-worker suites) | 7041 passed, 0 failed, 0 skipped, 0 xfailed (baseline 6934 + 107 new) |
| Hygiene: public gate + hygiene v2, strict | 244 passed, 0 skipped |
| check_pr_rules.py | R1-R12 OK |
| EAC Worker: tsc + vitest | tsc OK, 34 passed |
| EAC live Worker <-> Python signed round-trip | 8/8 passed |
| KV Worker: tsc + vitest | tsc OK, 402 passed |
| Dashboard: typegen + tsc + vitest + anti-slop + next build | OK, 99 passed, 0 findings, build OK |
| Playwright desktop 1440x900 + mobile 375x812 + live smoke | GitHub Actions only (browser download blocked in the audit sandbox) |

## Verdict

GO for Prompt 2 (live production smoke test), once the CI run of this PR is 7/7 green and the owner has set the
variables of the contract above. Nothing was deployed and no live secret was touched by this audit.
