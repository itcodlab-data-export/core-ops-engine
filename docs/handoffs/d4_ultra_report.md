# D4-ULTRA handoff - channel governance, onboarding verifier, cluster contracts

Worker: D4-ULTRA. Branch: `feat/d4-ultra-channel-governance` (fresh from `origin/main`).
Code commit: `f73ea1b0d28576d9bf01e379203e017d93012d1f`. This report is the next commit on the same branch.
PR left OPEN (not merged). Every commit carries `[skip ci]`. PR #10 untouched; the tracker sheet is Gemini's.
Stands on main alone: no import from the unmerged D4 `core_os/cluster/` or `core_os/onboarding/`; the new
folders carry their own small catalog that mirrors the D4 3-YAML keys.
Scope: defensive and compliant only. Owned / authorized accounts, official APIs, read-only verification.
No anti-detection, account-farm, fingerprint, proxy or CAPTCHA logic; those words are flagged as leaks.

## Wave 1 - `core_os/channel_governance/`
- `catalog.py`: channels and lanes, aliases (meta / x / linkedin), providers, actions, pipelines, 3-YAML keys.
- `matrix_guard.py`: `MatrixGuard` - email ALLOW by default; meta / x / linkedin FROZEN until a `SignOff`
  (approver `human_owner`, ticket, max 30-day life, action scope, SHA-256 seal) is valid. Unknown channel = BLOCK.
  A sign-off only lifts the matrix freeze; shield + UPE still decide each job. Run-time `freeze()` is sticky.
  `audit_policies()` flags any `enabled: true` the matrix does not allow; `digest()` = state checksum.
- `schema_diff.py`: `diff_bundle()` / `diff_all()` - missing / extra keys and files, exact types (bool never
  counts as int), TTL `timeout_s` 1..60, quota limits within the pinned `safety_guard.CEILINGS` and rising,
  lane / provider / pipeline / warm-up profile fit, plus leaks: mail tokens or any domain in a social bundle,
  social tokens in mail, forbidden capabilities, and one domain reused across channels.
- `hygiene.py`: RFC 2606 / 6761 domain, e-mail, phone and secret scan; findings never echo values.

## Wave 2 - `core_os/onboarding_verifier/`
- `state_verifier.py`: `verify_transitions()` (lane pipeline order, `REJECTED_FAIL_CLOSED` terminal),
  `verify_dns()` (ownership TXT, one SPF ending -all/~all, MX, DKIM key, one DMARC with quarantine/reject and
  pct 100, sending domain isolated from the primary: not equal, parent or child), `verify_warmup()` (pinned
  `WARMUP_RAMP` caps per day, then mail_daily; complete after 14 days), `verify_readiness()`. Read-only.
- `quarantine_hooks.py`: `evaluate()` / `evaluate_all()` - HMAC account refs only (raw addresses refused).
  Secret-broker failure = FREEZE until human review; OTP / 2FA strikes use the pinned thresholds
  (1 = 72 h HOLD, 2 = 336 h HOLD, 3 in 14 days = RETIRE); malformed input = FREEZE. Sealed, order-independent.

## Wave 3 - `core_os/cluster_contracts/`
- `parity_suite.py`: WB, M, RM, DEV M report contracts mapped onto the C4 telemetry envelope and its C2
  control projection. `check_contracts()` = 0 drift on the shipped contracts; `parity()` / `verify_c4()`
  catch unknown, missing or mistyped fields, unknown status, body / constant tamper and digest mismatch.
- `handoff_indexer.py`: `build_manifest()` / `verify_manifest()` / `from_json()` - sorted, CRLF-normalised
  SHA-256 manifest with a seal; relative regular files only (no `..`, absolute path or symlink); mount notes
  are single lines that pass the hygiene scan. `d4_ultra_paths()` lists this delivery's artifacts.

## Wave 4 / 5 - tests and verification
- `tests/ultra_d4_governance/` (8 files): 488 passed, 0 failed, 0 skipped, 0 xfailed.
- Full suite with real Postgres 16: 739 passed (251 on main + 488 new), 0 failed, 0 skipped, 0 xfailed.
- `python tools/check_pr_rules.py`: R1-R12 OK. Every module under 150 lines. CI skipped by `[skip ci]`.

## Master Shift notes
- Mount after D4 (PR #10) merges: wire `diff_bundle()` and `MatrixGuard.audit_policies()` in front of the D4
  channel loader, and `quarantine_hooks` directives into the owner runbook; catalogs must then match.
- STATE.md / CHANGELOG.md entries are left to the merging session (locked for workers).
- Not done here: a real DNS probe adapter, and applying directives to `account_shield_state` (needs a DB step).
