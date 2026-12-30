# ARCHITECTURE - core-ops-engine (locks)

## Runtime config (fail closed)
- `core_os/config.py` reads every endpoint, DSN, token, key and the branch policy from env plus one
  private JSON file outside the repo. Missing, non-TLS DSN, non-https Worker URL, short token, reused key
  or a policy file inside the repo -> `ConfigError`; nothing starts. The public repo has no live values.

## Locked principle
`Queued != Authorized | Authorized != Executed | Executed != Confirmed`

| Word | Meaning in code |
|---|---|
| Queued | `mbc_jobs.state = QUEUED` |
| Authorized | UPE `authorize()` returned ALLOW + a short-lived permit; `state = AUTHORIZED` |
| Executed | `provider.send` called after T-1s revalidation; `state = DISPATCHING -> ACCEPTED` |
| Confirmed | an inbound provider sent check said so; `state = CONFIRMED` |

## Layers in PR #1
- **Layer 3 DB (Neon Free Postgres)**: source of truth. Short sessions only (Claim-All-Then-Close):
  one connection, one short transaction, closed before any external work. Neon can auto-suspend.
- **Layer 3 MBC queue**: `claim_batch` claims a bounded batch with `FOR UPDATE SKIP LOCKED`.
  Every claim / takeover / reap bumps `fencing_token` and `lease_generation_id`.
- **BBC fencing**: every state write is `WHERE job_id = $1 AND fencing_token = $2`;
  0 rows -> `StaleWorkerError` raised before any outbound side effect.
- **CO1 pacing**: 10-minute slices, platforms interleaved (seeded shuffle), hard ceiling 10 API/mail + 2 Browser
  per slice and at run time (`ConcurrencyGate`). Pacing and concurrency only.
- **CU guard**: NORMAL < 75 % < THROTTLE (half batch) < 85 % SOFT_STOP (no new claims) < 95 % HARD_STOP.
  Unknown usage = HARD_STOP.
- **Layer 5 UPE+IDG** (`core_os/upe.py`), the only chokepoint for outbound actions:
  1. global suppression (DENY) + current `suppression_version`
  2. compliance: US CAN-SPAM, IN DPDP provenance (lawful basis + notice from 13 May 2027), UK PECR corporate + TPS;
     CA, DE, AE and anything unknown -> DENY
  3. account ownership, lead eligibility, branch authorization
  4. per-prospect lock + permit (60 s API/mail, 180 s browser)
  5. deterministic `idempotency_key`; ledger `PENDING -> DISPATCHING -> ACCEPTED -> CONFIRMED`;
     crash / timeout -> `UNKNOWN -> RECONCILIATION_REQUIRED`, zero blind retries
  6. T-1s: Neon pre-check -> EAC `/revalidate` -> Neon final gate (row lock on the suppression counter,
     so an opt-out cannot slip between the check and `DISPATCHING`) -> send.
  Every decision writes an append-only `policy_decisions` row.
- **Layer 3 EAC** (`apps/eac-worker`): Cloudflare Worker + one global SQLite Durable Object
  `ExecutionAuthCoordinator`. Tables: meta (suppression_version, kill_switch, neon_sync_watermark_ts),
  suppressed(contact_hmac), locks(prospect_key, job_id, fencing_token, expires_at_ms).
  `/sync` (bearer EAC_SYNC_TOKEN) merges monotonically; `/revalidate` (bearer EAC_REVALIDATE_TOKEN) answers
  ALLOW / DENY / HOLD. Missing secrets -> 503. Stale watermark (> MAX_LAG_MS, default 120 s) -> HOLD.
  KV: none in PR #1; if added later it is a read-only cache with zero auth authority.
- **Layer 3 secrets** (`core_os/secret_broker.py`): ROOT_MASTER_KEY_V<n> from env only;
  subkey = HKDF-SHA256(root, info = branch|account|v<n>); AES-256-GCM with AAD bound to the scope;
  rotation by re-encrypting to the newest version; one-time lease tokens (default 60 s, max 300 s);
  BACKUP_MASTER_KEY must differ from every root key; `RedactingFilter` scrubs logs.
- **Layer 7 return loop** (`core_os/inbound.py`, `core_os/outbox.py`): inbound events are checked for
  source allow-list, HMAC signature and a timestamp window, deduplicated by `event_id`, and applied in the
  same transaction as their outbox rows. The dispatcher pushes to EAC `/sync` with bounded retries,
  then DLQ. The watermark sent to EAC never passes the oldest unsent (PENDING or DLQ) event, so a stuck
  event makes EAC stale and every dispatch HOLDs (fail closed).

## Layer 6 shield (PR #2 slice)
- One registry, SH-01..SH-54, in `core_os/safety_guard.py`. Every layer is PROTECTIVE (20) or DECLINED (34).
- PASS only when a check returns the PASS object. Missing check, other value or exception = BLOCK.
- Gate 1 pre-flight, Gate 2 mid-flight, Gate 3 post-flight, Gate 4 hash lock. `authorize` runs 4, 1, 3;
  `dispatch` runs all four in the final-gate transaction, with the account row and a dispatch lock held.
- Protective block = HOLD. Declined block = DENY. Mail skips declined layers; every other lane gets them.
- The ATTEMPT event commits before the send, so a crash still counts against every cap.
- Gate 3 write side: challenge -> 72 h / 14 d / retired ladder; 2 canary challenges in 48 h -> branch freeze;
  changed provider contract -> branch freeze at once. A person clears freezes. No standby account swap.
- Hash lock limits: it catches unreviewed drift, not a reviewer who approves both the change and the new lock.
  R10 pins the ceilings and layer split a second time.

## State machine (`execution_ledger` CHECK)
NEW->PENDING, PENDING->DISPATCHING, DISPATCHING->ACCEPTED, ACCEPTED->CONFIRMED,
DISPATCHING->UNKNOWN, UNKNOWN->RECONCILIATION_REQUIRED, RECONCILIATION_REQUIRED->CONFIRMED|ABORTED.

## Free-tier budget (zero cost)
- Neon Free: 100 CU-hours/month, 1 GB, 5-min auto-suspend -> short sessions + CU guard.
- Cloudflare Workers Free: 100K requests/day, SQLite Durable Objects 13K GB-s/day, 5 GB, reset 00:00 UTC.
- GitHub Actions Free for CI and cron workers. No paid API, KMS, proxy or database.

## Proof suites (CORE-008, tests/test_core008_chaos.py)
1. Stale-worker fencing chaos -> StaleWorkerError, 0 double dispatches.
2. TOCTOU opt-out race -> DENY/HOLD at T-1s, 0 messages.
3. Mid-dispatch crash -> UNKNOWN -> RECONCILIATION_REQUIRED, 0 blind retries, sent check resolves.
4. EAC / Neon outage -> HOLD, 0 outbound actions.
