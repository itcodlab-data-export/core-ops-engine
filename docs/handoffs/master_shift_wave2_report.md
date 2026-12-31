# Master Shift wave 2: PR #19-#34 integration, P0 security closure, production readiness

Owner: Core Ops. Branch `feat/master-shift-wave2-ultra-p0-integration`, stacked on PR #1
(`feat/master-shift-wave-integration`). PR #2 is left open, PR #1 is untouched. Nothing is deployed.

## Merge order
1. PR #1 (wave 1), then 2. PR #2 (this branch, base = PR #1's branch; retarget to `main` after PR #1 merges).

## What came in (clean file snapshots, no private history)
| Old PR | Content |
|---|---|
| #19 D5-MEGA | reconciliation, DNS drift monitor, replay / cooldown guard |
| #20 C2-MEGA | Postgres repositories, RLS, audit chain, rate limits, shift dry-run |
| #21 D1-ULTRA | copy engine, reply bot detector, copy brain, geo compliance, ML export (no warm-up engine) |
| #22 C4-ULTRA | extended telemetry feeds, pause enforcement, shift manifest, parity |
| #23 C5-MEGA | security_chaos and load_bench suites |
| #24 C1-ULTRA | merge planner, DR policy (6-8 day Drive retention, R2 not connected, 0 deletion), health reconciler |
| #25 D3-ULTRA | chaos drills, quota governor, migration guard |
| #26 D1-5WAVE | hardening gates, structural copy linter, fixed opt-out footer (no spintax, no spam-word list) |
| #27 D5-ULTRA, #28 D4-ULTRA, #29 D3-WAVE-2 | swap approval gate, channel governance, epoch forensics, migration drift guard |
| #30 C3-ULTRA | KV worker hardening, hygiene scanner v2 |
| #31 MASTER-SHIFT-P0 | EAC redirect lock, reason / byte guards, gate filter (wins on the 8 overlapping files) |
| #32 C4-SHIFT, #33 C1-SHIFT-V2 | parity / hygiene ledger, DR wiring adapters (its patch module is not applied) |
| #34 C3-WAVE-2 | KV cache writer, deploy guard, 17-check export verifier; its no-network FIX-1 applied |

Left out by the non-evasion lock, and confirmed absent: warm-up rings or inbox farming, spintax, spam-word lists,
rotating opt-out lines, anti-detection or account-farm code. `warmup` in the code means the protective 14-day
volume ramp of the shield (fewer sends, never more).

## Security closure
- 13 of 13 `test_gap_*` contracts now assert the fixed behaviour (2 by PR #31, 11 here); 0 `known_gap()` left.
- C5's 4 low findings: NUL in `reason`, 16 KB byte cap, gate filter (all via #31), query strings (bridge allowlist).
- EAC: eac-attest-v2 signs kid, path, nonce, tenant, issued_at, expires_at, decision, request hash, answer hash.
  Unsigned, tampered, expired, skewed (> 30 s) or unknown-kid answers = HOLD. The Worker answers 503 without a
  32+ char key. Plain http to 127.0.0.1 only with `allow_loopback` / `EAC_ALLOW_LOOPBACK_TEST=1`.
  Live round-trip (`tools/eac_live_roundtrip.py`, runs in CI): 8 / 8.
- D2: `ManagedHTTPClient` sends only to https public hosts on the account's `allowed_origins`; none = no send.
- D3: `HitlGate.for_tenant()`; another tenant's ticket reads as unknown on every call.
- CLI (#17) and backup client (#16 / #32): proxy variables ignored, no redirects, https only (backups),
  answer cap, errors name only the error type.
- Login lockout: per (tenant, HMAC fingerprint) and per trusted peer, in Postgres; a valid token is never locked
  out; spoofed X-Forwarded-For ignored; database down = 503. 100 bad logins from A: B still gets 200.
- Live telemetry: `telemetry_signals` writers (Neon CU, Drive / R2 backups, watchdog), UNKNOWN / STALE readers.
- PR #18 idle-zero-poll proof waits for the server to drop closed sessions: 50 / 50 runs, 0 flakes.

## Migrations (Postgres 16)
001, 002, 003 (control plane), 004 (role, RLS, append-only, pause trigger), 005 (unique job_id, lockout, telemetry).
Fresh apply + 3 repeated applies: NO_DRIFT. Failure at every one of 82 statements: 0 orphans (transactional),
detected and healed (autocommit). D3 checker: GRANT and guarded DO blocks classified, anything else fails closed.
RLS stress: role `core_os_control` NOBYPASSRLS, 32 workers x 25 sessions 0 leaks, 200 reused-connection rounds,
9 hostile tenant strings refused, pause-vs-authorize race 0 authorizations while paused, pause unknown = HOLD.
Reaper: 400 / 400 real children killed and collected, 0 zombies. Neon schedule ceiling: hourly 15.6 CU-h PASS,
every 10 minutes around the clock 111.6 CU-h HARD_BLOCK.

## Verification (local, fresh, after the last edit)
See the PR description for the exact counts of every suite and the CI run.

## Go-live checklist (owner, after both merges)
1. Bind tenants: `tenant_branches` rows for every branch; `CONTROL_TENANT_ID` per control API.
2. Secrets (deploy secrets only): `EAC_ATTEST_KEY` + `EAC_ATTEST_KID` on the Worker and the engine,
   `EAC_ALLOWED_ORIGINS`, `CONTROL_API_LOCKOUT_KEY`, `CONTROL_API_TRUSTED_PROXIES`, KV `KV_NAMESPACE_ID`, DR secrets.
3. Verify the Worker signing key with `tools/eac_live_roundtrip.py` logic against the deployed Worker.
4. KV worker: render config, preflight GO, `npx wrangler deploy -c dist/wrangler.deploy.json` (`npm run deploy` is blocked).
5. Copy the DR cron templates in only after their secrets exist; they stay off until then.
6. One kill-switch OFF transition, only after 1-5 pass.
7. Only then decide on deleting the old private repository.
