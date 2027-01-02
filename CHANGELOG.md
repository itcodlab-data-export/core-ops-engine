# CHANGELOG

## 0.4.2 - 2027-01-02 - Audit P2: adversarial shield proof (in review, stacked on AUDIT-1 (PR #3))
- tests/shield_adversarial_proof: real attacks on all four gates; 14 cracks found, each fixed after a failing test.
- Kill switch is asked again inside the final transaction; its events are versioned on both EAC sides.
- Stored job, lead country, domain suppression, UK free mailboxes and source_url are enforced in authorize.
- Backup client and CLI: public https targets only, no header injection; CONTROL_API_ALLOW_PRIVATE opt-in.
- Reaper always flushes before a kill and survives a hanging flush; NaN / infinite budgets hard-stop.
- R11 / R12 catch process, asyncio, dynamic-code and run-time patching routes.
- tools/live_smoke.py: read-only live check; live round-trip 16 checks with a hostile relay.
- Merged with AUDIT-1: its env-var contract lists the two new names; live smoke reads EAC_WORKER_URL.

## 0.4.1 - 2027-01-02 - AUDIT-1 micro-level system audit (in review, stacked on PR #2)
- P1: HITL approvals port is tenant-bound; engine DB sessions carry a 15 s statement_timeout (backups: snapshot
  session, 10 min); STATE.md no longer lists legacy env names as go-live needs.
- P2: HKDF broker reads ROOT_MASTER_KEY_V1; control API EAC client reads only its given env; EAC clock-skew cases
  resolve now at run time. Go-Live env-var contract in docs/handoffs/audit_p1_micro_system_report.md, locked by test.
- New locks: 32 workers on default max_connections=100, kill switch under 32 workers, 1,000-login flood, 33 SSRF
  payloads, 3x migration apply with no drift, atomic failed migration.
- Tests: pytest 7041 (+107), hygiene 244, eac-worker 34 + live round-trip 8/8, kv-cache-worker 402, dashboard 99;
  0 failed / 0 skipped / 0 xfailed.

## 0.4.0 - 2026-12-31 - Master Shift wave 2: PR #19-#34 + security closure (in review, PR #2)
- Clean snapshots of wave PRs #19-#34 (D5-MEGA, C2-MEGA, D1-ULTRA, C4-ULTRA, C5-MEGA, C1-ULTRA, D3-ULTRA, D1-5WAVE,
  D5-ULTRA, D4-ULTRA, D3-WAVE-2, C3-ULTRA, MASTER-SHIFT-P0, C4-SHIFT, C1-SHIFT-V2, C3-WAVE-2). Overlaps: #31 wins.
- EAC attest v2 on both sides; Worker answers 503 without a key; live Worker <-> Python round-trip in CI.
- Closed: traceback redaction, SH-12 field names, inbound type and contact-ref checks, 64 KB payload cap,
  unique idempotency job_id, D2 SSRF allowlist, D3 tenant check, CLI / backup proxy leak, https-only backups,
  answer cap, dashboard query allowlist (C5 finding 4), scoped Postgres lockout, live telemetry staleness.
- Migrations 003-005 in migrations/; D3 checker classifies GRANT and guarded DO blocks (fail closed otherwise).
- Hygiene v2 is the second leak gate; legacy tests/hygiene removed. Idle-zero-poll proof made deterministic.
- `npm run deploy` of the KV worker is blocked; deploy only through the guarded config + preflight.

## 0.3.0 - 2026-12-31 - Master Shift: wave 2 integration (in review)
- Content of wave PRs #4-#18 (D1-D5, C1-C5, MEGA follow-ups) brought in as one squashed change.
- Legacy compliance / inbound / scheduler modules moved into their packages; loader shims removed.
- core_os/backups renamed core_os/backup_vault; reviewed HTTP clients for the ops CLI and DR storage
  activated as R12 import exceptions; api/requirements.txt merged into requirements.txt.
- api/live.py mounts the control plane on the live control bridge plus seven extended feeds; the
  dashboard proxy allows those feeds. Personal names for design gates come from env only.
- Public gate: exact per-file host exceptions for fixed protocol constants; C3 leak gate strict.
- Fix: the reaper no longer reports a zombie child as collected.
- CI adds kv-cache-worker, dashboard and Playwright e2e jobs.
- Tests (local): pytest 2258 passed, leak gates 93 passed, eac-worker 31, kv-cache-worker 131,
  dashboard 85 passed; 0 failed / 0 skipped / 0 xfailed.

## 0.2.1 - 2026-12-30 - Public-repo migration
- Fresh single-commit history; generic names; no live config, domain, person or client data.
- core_os/config.py: fail-closed runtime config (env + private policy file outside the repo).
- Inbound form source label comes from runtime policy instead of code.
- tests/test_public_repo_hygiene.py: blocks secrets, DSNs, emails, phones, non-example URLs, hashed
  business / personal terms and private-brain folders; runs as its own CI job.
- CI: least-privilege token, workflow+ref concurrency, actions pinned to commit SHAs, no secrets,
  no pull_request_target, quiet numeric logs.

## 0.2.0 - 2026-12-30 - Shield Pipeline (CORE-009..CORE-014)
- Fail-closed shield registry SH-01..SH-54 and 4-gate engine, run inside UPE authorize and dispatch.
- 20 protective layers enforced: SH-12, 13, 15, 19-26, 32, 36, 37, 46-50, 52.
- 34 layers declined (anti-detection and account de-linking): never implemented, always BLOCK.
  Standby auto-swap (part of SH-20) and the browse-only phase (part of SH-48) are left out too.
- Migration 002: account_shield_state, account_events (append-only), branch_freezes, branch_waves,
  shield_evaluations (append-only).
- Inbound loop feeds delivery, reply, bounce, opt-out and security alerts to the shield.
- SHA-256 safety lock, tools/safety_lock.py, CI rules R9-R12.
- Changed test: test_permit_ttls now expects an automated social browser job to be denied.
- Tests: pytest 251 passed, EAC vitest 31 passed; 54 shield tests, one per layer.

## 0.1.0 - 2026-12-30 - Distributed Execution Core (CORE-001..CORE-008)
- Repo bootstrap: CLAUDE.md, STATE.md, ARCHITECTURE.md, CHANGELOG.md, strict .gitignore, CI workflow,
  tools/check_pr_rules.py (R1-R8), tools/assert_clean_junit.py.
- Migration 001: account_pools, mbc_jobs (BIGINT fencing_token, lease_generation_id), global_suppression +
  suppression_version_counter, prospect_locks, policy_decisions (append-only), idempotency_keys,
  execution_ledger (append-only, legal transitions only), transactional_outbox, inbox_deduplication,
  raw_leads_intake, branch_memories, dev_memory_events, schema_migrations (checksum drift refused).
- MBC queue with Claim-All-Then-Close, BBC monotonic fencing + StaleWorkerError, dead-dispatch reaper,
  CO1 slice planner + run-time concurrency gate, Neon CU guard 75/85/95.
- UPE+IDG fail-closed gate and dispatch path with EAC T-1s revalidation and Neon final gate.
- Dynamic compliance engine (US CAN-SPAM, India DPDP provenance incl. 13 May 2027 switch, UK PECR).
- EAC Cloudflare Worker + SQLite Durable Object with shared JSON contract.
- HKDF secret broker (AES-256-GCM, rotation, one-time leases, independent backup key, redaction).
- Inbound return loop + transactional outbox dispatcher with bounded retries and DLQ.
- Four chaos / concurrency proof suites.
