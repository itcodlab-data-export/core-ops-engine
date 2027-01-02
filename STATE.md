# STATE - core-ops-engine (keep < 80 lines, no commit SHAs here)

Updated: 2027-01-02
Done: slice 1, distributed execution core (CORE-001..CORE-008).
Done: slice 2, shield pipeline (CORE-009..CORE-014).
Done: public-repo migration: fresh history, fail-closed runtime config, hygiene gate, hardened CI.
In review: Master Shift wave 1 (CORE-015..CORE-026 plus MEGA follow-ups) as PR #1, not merged.
In review: Master Shift wave 2 (ULTRA / SHIFT / C3-WAVE-2 follow-ups + security closure) as PR #2, stacked on PR #1.
In review: AUDIT-1 micro-level audit fixes, as PR #3, stacked on PR #2 (report in docs/handoffs).
In review: Audit P2 (shield proof, 14 cracks fixed, live smoke tool) as PR #4, stacked on PR #3.
Tests: 0 failed / 0 skipped / 0 xfailed (counts in CHANGELOG).
Next: owner review; merge PR #1, #2, #3, then #4; then the activation steps below.

## Master Shift wave 2 (PR #2)
- Clean file snapshots of the old wave PRs #19-#34 (no history). Left out by scope: warm-up networks, spintax,
  spam-word lists, rotating opt-out lines, anti-detection; none existed in those PRs.
- Security closure: 13/13 security_chaos gaps now enforced; EAC answers signed (eac-attest-v2: kid, tenant,
  issued/expires, decision, request hash) by the Worker, verified by core_os/eac.py; loopback EAC is opt-in.
- D2 outbound allowlist (transport/target_guard.py), D3 tenant-scoped HITL, CLI and backup clients ignore proxies.
- Scoped Postgres login lockout (tenant + fingerprint, trusted peer); live telemetry signals with UNKNOWN / STALE.
- Migrations 003 / 004 (control plane, RLS) moved into migrations/, 005 (unique job_id, lockout, telemetry).
- Neon schedule ceiling: cu_guard.check_schedule (hourly PASS, 10-minute around the clock HARD_BLOCK).
- Leak gates: hygiene v2 replaces the PR #7 scanner; tests/test_public_repo_hygiene.py stays strict.

## Master Shift (wave 2) contents
- Runtime sandbox + two-stage reaper, managed HTTP client + gateway watchdog, 7-trigger HITL gate.
- Channel loader, core cluster, authorized onboarding, cross-account adapters, CD-01..10 deliverability.
- Control plane API (api/), live control bridge + extended feeds (api/live.py), ops CLI, dashboard,
  Playwright pack, KV read-only cache worker, encrypted backups + DR storage, heartbeat, dev memory,
  wiring / webhooks / compliance, inbound loop engines, slot scheduler, soak + telemetry, leak gates.

## Still to activate (owner)
- docs/dr_templates: backup and heartbeat cron workflows need their secrets before they are copied in.
- Ports without a source read "not connected": approvals, sync push, EAC lag / quota, adapter health.
- EAC: set EAC_ATTEST_KEY (+ EAC_ATTEST_KID) on the Worker and the client, EAC_ALLOWED_ORIGINS on the client.
- Control API: CONTROL_API_LOCKOUT_KEY (32+), CONTROL_API_TRUSTED_PROXIES (the dashboard host only).
- EAC Worker and client must be deployed together (kill-switch version). Leads need source_url / source_url_ref.
- CLI to loopback / tailnet needs CONTROL_API_ALLOW_PRIVATE=1. Smoke after cutover: python tools/live_smoke.py.
- Domain suppression: store InboundWebAdapter's domain HMAC through suppress(); the lookup already blocks.
- Each ManagedHTTPClient account needs its allowed_origins; without one nothing is sent.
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
- No database, Worker or secret exists for this repo. Deploy needs are supplied privately at runtime.
- The exact names per component (engine wiring, control API, EAC Worker, KV Worker, DR jobs) are the Go-Live
  env-var contract in docs/handoffs/audit_p1_micro_system_report.md, locked by tests/audit_p1/test_env_contract.py.
  The engine and the control API read NEON_DSN and EAC_WORKER_URL; core_os/config.py names are legacy, unused.
