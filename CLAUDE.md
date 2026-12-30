# core-ops-engine - agent router (read first, keep < 60 lines)

Generic, config-driven, fail-closed distributed execution core. Public repository.
Locked principle: Queued != Authorized | Authorized != Executed | Executed != Confirmed.

## Read order
1. STATE.md (where things stand), 2. ARCHITECTURE.md (locks), 3. CHANGELOG.md (history).
Work in slice order. Never start a slice before the previous one is merged and green.

## Public-repo rules (hard)
- This repo holds only the generic engine, synthetic tests and neutral docs.
- No live config, real domain, person, client, email, phone, sheet/drive link, DSN, URL or key in any file.
- Runtime values come only from env + one private policy JSON outside the repo (core_os/config.py).
  Missing or unsafe value = ConfigError, the process does not start.
- tests/test_public_repo_hygiene.py must pass on every PR; never weaken it to make a change pass.
- Never track: .env*, *.pem, *.key, *.csv, *.sqlite, CLAUDE.local.md, rulebooks/, lessons/, memory/.

## Engine rules
- Fail closed: any DB / EAC doubt = HOLD, 0 outbound actions.
- Every outbound side effect goes through core_os/upe.py (UPE+IDG). Nothing else calls provider.send.
- Every UPDATE of mbc_jobs carries the fencing token; 0 rows -> StaleWorkerError before any side effect.
- UNKNOWN -> RECONCILIATION_REQUIRED: zero blind retries; only a provider sent check resolves it.
- Migrations: forward-only, IF NOT EXISTS / OR REPLACE, double-apply safe. No DROP / TRUNCATE / DELETE.
- Secrets: env / deploy secrets only. ROOT_MASTER_KEY_V<n> and BACKUP_MASTER_KEY never in the DB, git or logs.
- Zero PII: contacts are HMACs; logs carry ids and counts only.
- Shield: declined layers (anti-detection, account de-linking) are never implemented; they stay BLOCK.
- Changed safety_guard / shield / upe? Review, then `python tools/safety_lock.py --write`.
- Free tiers only. No paid APIs.

## Tests (tests first)
- Python: `python -m pytest -q` (needs Postgres; CORE_OS_TEST_DSN, default host=127.0.0.1 user=postgres).
- Hygiene: `python -m pytest -q tests/test_public_repo_hygiene.py`.
- EAC worker: `cd apps/eac-worker && npm ci && npx tsc --noEmit && npx vitest run`.
- Gate: `python tools/check_pr_rules.py`.
- Done = 0 failed, 0 skipped, 0 xfailed everywhere + CI green.

## Layout
- core_os/config.py (fail-closed runtime config), db.py (short sessions, migrations), mbc.py (queue,
  fencing, reaper), scheduler.py (slice pacing), cu_guard.py (75/85/95), compliance.py, upe.py (gate +
  dispatch), eac.py (EAC protocol), shield.py (SH-01..54 engine), safety_guard.py (ceilings, registry, lock),
  outbox.py (outbox -> EAC /sync, DLQ), inbound.py (return loop), secret_broker.py (HKDF/AES-GCM).
- apps/eac-worker: Cloudflare Worker + SQLite Durable Object (ExecutionAuthCoordinator).
- contracts/eac_contract.json: shared EAC cases, replayed by Python and the Worker.

## Merge
- Squash-merge only after every CI job (hygiene, python, eac-worker, check_pr_rules) is green.
