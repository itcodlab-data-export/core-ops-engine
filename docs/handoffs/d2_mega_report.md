# D2-MEGA handoff: live runtime wiring, signed cross-account webhooks, DPDP/CAN-SPAM compliance

Branch `feat/d2-mega-wiring-webhooks-compliance` from `origin/main` (d2da45d). Core engine.
Code commit `70148f5` (this report is the next commit on the same branch). PR #4 untouched.
Scope: official-API ops only. No anti-detection, fingerprinting, IP rotation or CAPTCHA logic.

## Files (exclusive paths only)
- `core_os/wiring/`: `config_loader.py`, `network_bindings.py`, `runtime_factory.py`, `preflight_check.py`
- `core_os/webhooks/`: `hmac_signer.py`, `dispatcher_dlq.py`
- `core_os/compliance/`: `__init__.py`, `consent_engine.py`, `erasure_ledger.py`, `suppression_sync.py`
- `tests/wiring_compliance/`: conftest + 8 test modules (284 tests, offline, no DB, no network)
- Not touched: `STATE.md`, `CHANGELOG.md`, `pyproject.toml`, `.github/workflows/`, `core_os/transport/`,
  `core_os/watchdog/`, `api/`, `apps/`, `channels/`, other workers' folders. Every module < 150 lines.

## Module 1: wiring
- Env vars (all required): `NEON_DSN` (postgresql scheme, sslmode require/verify-*), `EAC_WORKER_URL` (https),
  `EAC_SYNC_TOKEN`, `EAC_REVALIDATE_TOKEN`, `ROOT_MASTER_KEY_V<n>`, `BACKUP_MASTER_KEY`, `WEBHOOK_HMAC_SECRET`,
  `ERASURE_HMAC_KEY` (base64, 32+ bytes), `CORE_OS_ALERT_URL` (https, same name as the D2 watchdog),
  `ADAPTER_ENDPOINTS` (`name=https://...` comma list). Optional `CORE_OS_MONTHLY_BUDGET_INR` must be 0.
- `MissingConfigError` names the variable, never the value; `Settings` repr is all `[REDACTED]`; loaded secrets
  are registered with the secret broker's log redaction. Key separation: BACKUP != every ROOT; webhook and
  erasure keys distinct from each other and from root/backup; the two EAC tokens differ.
- `NeonPoolPolicy`: min 0, max 1..10, idle close < 300 s, no idle polling (Neon auto-suspend safe);
  `claim_all_then_close()` closes the session before external work; `should_poll()` = Idle-Zero-Poll.
- `build_runtime()`: opens nothing; transport, DLQ and nonce store must be injected (fail closed).
- `python -m core_os.wiring.preflight_check`: env, key separation, runtime build, Rs 0 ceiling, probes
  (default Neon `SELECT 1` + EAC empty-request -> DENY/BAD_REQUEST; injectable). Exit 0 only on full PASS.

## Module 2: webhooks
- Signature `v1=` HMAC-SHA256 over `v1:<ts>:<nonce>:<body>`; headers `x-core-timestamp|nonce|signature`.
- Verify order: shape -> skew (+-300 s, else `ReplayAttackError`) -> constant-time signature (else
  `InvalidSignatureError`) -> nonce store (duplicate = `ReplayAttackError`). Forged calls cannot burn nonces.
  Both errors subclass `InboundRejected`. Production needs a shared nonce store (EAC DO or Neon).
- Envelope: canonical JSON, deterministic `idk_` key from topic + body, raw email / phone payloads refused.
- Retry only 502/503/504/timeout (5 attempts, 2 s x2, cap 300 s); 400/401/403 and any other status go straight
  to the DLQ. DLQ record = idempotency key, topic, attempts, last status, reason code. No body/URL/headers.

## Module 3: compliance
- `core_os/compliance.py` is shadowed by the new package, so `__init__.py` loads it unchanged (runpy) and
  re-exports `check`, `normalize`, `ComplianceResult` and constants. UPE and `test_core004` pass as before.
  Master Shift follow-up: move that file into the package as `jurisdiction.py` and drop the loader.
- Consent: `EXPLICIT_OPT_IN`, `LEGITIMATE_BUSINESS_INQUIRY`, `WITHDRAWN`, `SUPPRESSED`; anything missing,
  unknown or contradictory = BLOCK. DPDP: consent-manager id from 2026-11-13, notice from 2027-05-13.
  Inquiry basis: 90-day window, purpose `inquiry_response`, CAN-SPAM opt-out honored for US mail.
- Erasure: identifiers normalized and hashed with `ERASURE_HMAC_KEY` (`eh1_`); immutable receipts and
  read-only tombstones; idempotent; raw / normalized identifier in any field = refused.
- Suppression: deltas move `suppression_version` by exactly +1 (`apply_delta` refuses gaps/replays);
  `sync_fields()` feeds EAC `apply_sync`; freemail domains never suppressed domain-wide, exact mailbox instead.

## Verification (fresh, after final edit, Python 3.13, local Postgres 16)
- `pytest tests/wiring_compliance/ -q`: 284 passed, 0 failed, 0 skipped, 0 xfailed
- `pytest -q` (full): 535 passed, 0 failed, 0 skipped, 0 xfailed (`assert_clean_junit` OK)
- `python tools/check_pr_rules.py`: OK (R1-R12)
