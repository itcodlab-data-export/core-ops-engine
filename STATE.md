# STATE - core-ops-engine (keep < 80 lines, no commit SHAs here)

Updated: 2026-12-30
Done: slice 1, distributed execution core (CORE-001..CORE-008).
Done: slice 2, shield pipeline (CORE-009..CORE-014).
Done: public-repo migration: fresh history, fail-closed runtime config, hygiene gate, hardened CI.
In review: Master Shift (wave 2, CORE-015..CORE-026 plus MEGA follow-ups) as one PR, not merged.
Tests: 0 failed / 0 skipped / 0 xfailed (counts in CHANGELOG).
Next: owner review of the Master Shift PR; then the activation steps below.

## Master Shift (wave 2) contents
- Runtime sandbox + two-stage reaper, managed HTTP client + gateway watchdog, 7-trigger HITL gate.
- Channel loader, core cluster, authorized onboarding, cross-account adapters, CD-01..10 deliverability.
- Control plane API (api/), live control bridge + extended feeds (api/live.py), ops CLI, dashboard,
  Playwright pack, KV read-only cache worker, encrypted backups + DR storage, heartbeat, dev memory,
  wiring / webhooks / compliance, inbound loop engines, slot scheduler, soak + telemetry, leak gates.

## Still to activate (owner)
- docs/dr_templates: backup and heartbeat cron workflows need their secrets before they are copied in.
- Ports without a source read "not connected": approvals, sync push, EAC lag / quota, adapter health.
- Channel pause is refused until UPE reads it; operator audit should move to an append-only table.

## Slice 2 contents
- Protective layers only: 20 layers enforced, 34 declined. Declined = hides automation or linked
  accounts; they always BLOCK, so automated social sending is off.
- core_os/shield.py engine + checks, core_os/safety_guard.py registry + ceilings, migration 002,
  contracts/safety_lock.json, rules R9-R12, UPE runs the shield in authorize and dispatch.
- Before an account can send it needs an account_shield_state row and a branch_waves row, else BLOCK.

## Slice 1 contents
- CORE-001 bootstrap, memory kit, CI, tools/check_pr_rules.py
- CORE-002 migrations/001 (13 tables + counter, append-only audit triggers)
- CORE-003 queue (Claim-All-Then-Close), 10-min slices (10 API / 2 Browser), fencing, CU guard
- CORE-004 UPE+IDG fail-closed gate, compliance (US / IN / UK; unknown jurisdictions blocked)
- CORE-005 EAC Worker + SQLite Durable Object (/sync, /revalidate), shared contract with Python
- CORE-006 HKDF-SHA256 scoped secret broker, AES-256-GCM, rotation, one-time leases, backup key, redaction
- CORE-007 inbound return loop (allow-list, HMAC, timestamp window, dedup) + outbox + DLQ
- CORE-008 four chaos suites

## Not deployed (by design)
- No database, Worker or secret exists for this repo. Deploy needs, supplied privately at runtime:
  CORE_OS_DB_DSN, CORE_OS_EAC_URL, EAC_SYNC_TOKEN, EAC_REVALIDATE_TOKEN, INBOUND_SIGNING_KEY,
  ROOT_MASTER_KEY_V1, BACKUP_MASTER_KEY, CORE_OS_POLICY_PATH.
