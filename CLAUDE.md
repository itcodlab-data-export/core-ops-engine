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
- Workers / dashboard: `npm ci && npx tsc --noEmit && npx vitest run` in apps/eac-worker, apps/kv-cache-worker,
  apps/dashboard (+ `node scripts/anti-slop.ts`, `npx next build`). E2E: tests/e2e (see its harness/).
- Gate: `python tools/check_pr_rules.py`.
- Done = 0 failed, 0 skipped, 0 xfailed everywhere + CI green.

## Layout
- core_os/config.py (fail-closed runtime config), db.py (short sessions, migrations), mbc.py (queue,
  fencing, reaper), scheduler/ (pacing.py + slot scheduler), cu_guard.py (75/85/95), compliance/
  (jurisdiction.py + consent / erasure / suppression), upe.py (gate + dispatch), eac.py (EAC protocol),
  shield.py (SH-01..54), safety_guard.py (ceilings, registry, lock), outbox.py (outbox -> EAC /sync, DLQ),
  inbound/ (return_loop.py + event engines), secret_broker.py + secrets_broker/ (HKDF/AES-GCM).
- core_os wave 2: transport, watchdog, runtime, hitl, adapters, deliverability, cluster, onboarding, wiring,
  webhooks, backup_vault, dr_storage, heartbeat, dev_memory, control_bridge, ops_cli, audit_export, soak,
  telemetry, migrations_verifier, release_ops. Network clients only in the R12 IMPORT_EXCEPTIONS files.
- core_os wave 2b (PR #2): db_repositories + tenant_guard (C2 Postgres, RLS, lockout), eac_attest, the ULTRA /
  SHIFT packages and kv_cache_writer / kv_deploy_guard / public_export_verifier (C3-WAVE-2).
- api/: control plane FastAPI (C2); api/live.py mounts it on core_os.control_bridge + extended feeds.
- apps/dashboard (Next.js control center), apps/kv-cache-worker (read-only UI cache), tests/e2e (Playwright).
- apps/eac-worker: Cloudflare Worker + SQLite Durable Object (ExecutionAuthCoordinator).
- contracts/eac_contract.json: shared EAC cases, replayed by Python and the Worker.

## Merge
- Squash-merge only after every CI job (hygiene, python, eac-worker, kv-cache-worker, dashboard, e2e,
  check_pr_rules) is green.
