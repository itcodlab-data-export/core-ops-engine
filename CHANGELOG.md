# CHANGELOG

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
