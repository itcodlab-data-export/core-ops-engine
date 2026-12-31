# D3-WAVE-2 report: epoch forensics, telemetry integrity guard, migration drift suite

Owner: IT Code Lab. Branch `feat/d3-wave2-soak-replay-forensics`, cut from `origin/main` (Shield Pipeline, PR #3).
PR #5, PR #18 and PR #25 are untouched; nothing is imported from their branches.
Commit SHA: see the PR head (a report cannot hold its own commit SHA).

## Simulated-only lock
Every drill is offline and deterministic: seeded traces, virtual clocks, scratch Postgres databases.
No network, no provider, no Neon or EAC call. Multi-region and Neon/EAC telemetry are simulated snapshots.

## Wave 1: epoch fencing and split-brain forensics (`core_os/chaos_forensics/`)
- `epoch_verifier.py`: verifies monotonic `fencing_token` per job and monotonic lease generation, zero
  dual writers per epoch, no write by a crashed or restarted worker with its old lease, no duplicate
  dispatch key, no trace gap, no clock regression. Empty or malformed trace -> `RECONCILIATION_REQUIRED`.
- `replay_sim.py`: seeded crash / restart simulator with a durable dispatch ledger and reaper re-grants;
  seven injectable defects (zombie write, duplicate dispatch, split brain, token reuse, generation reuse,
  clock regression, trace gap) prove the verifier catches each one.
- `trace_io.py`: JSON-lines replay; a bad line is a `MALFORMED` violation, never dropped.
- `fault_injector_matrix.py`: stale lease, clock skew, partial outbox commit, dropped ACK, telemetry
  blackout; all 32 combinations fail closed (`RECONCILIATION_REQUIRED` for an unknown outcome, else `HOLD`),
  zero blind retries.

## Wave 2: adaptive quota and telemetry degradation guard (`core_os/quota_governor_v2/`)
- `telemetry_integrity.py`: Neon CU, EAC and rate-limit snapshots must be present, fresh, not future-dated,
  SHA-256 checksum-valid, complete and numeric. Any failure -> `HARD_STOP`. 75 / 85 / 95 % levels;
  zero claims in `SOFT_STOP` and `HARD_STOP`.
- `wave_controller.py`: virtual-clock 2 -> 5 -> 15 -> 50 % waves (pinned `WAVES`), 48 h clean-window gate,
  window reset on THROTTLE / gap / out-of-order, rollback one wave on SOFT_STOP or error breach, to the
  first wave on HARD_STOP or invalid telemetry. Hash-chained audit trace with `verify_audit`.

## Wave 3: migration schema snapshot and drift guard (`core_os/migration_diff_guard/`)
- `catalog_snapshot.py`: read-only catalog + ledger snapshot (tables, columns, constraints, indexes,
  functions, triggers, migration checksums).
- `schema_canonicalizer.py`: canonical form, SHA-256 fingerprint, JSON drift verdict
  (`NO_DRIFT`, `ORPHANED_OBJECTS`, `DRIFT`, `INVALID_SNAPSHOT`).
- `sql_statements.py` + `rehearsal.py`: migrations 001 + 002 split into 41 statements; three repeated
  applies, a transactional and an autocommit failure at all 41 failure points, recovery re-apply, and a
  forward + rollback rehearsal (transaction rollback only: no DROP, TRUNCATE or DELETE).

## Wave 4 / 5: tests and verification
Fresh runs after the final edit, local Postgres 16 (CI skipped by `[skip ci]`):
- `pytest tests/ultra_d3_wave2/ -q`: 512 passed, 0 failed, 0 skipped, 0 xfailed.
- `pytest -q` (full suite): 763 passed, 0 failed, 0 skipped, 0 xfailed (251 on main + 512 new).
- `python tools/check_pr_rules.py`: R1-R12 OK.
- Hygiene scan (`tests/ultra_d3_wave2/test_hygiene.py`): 0 violations across every new file
  (no secrets, no personal data, RFC 2606 domains only, no network imports, modules <= 150 lines).

| Area | Tests |
|---|---|
| Epoch verifier + crash/restart sim | 108 |
| Trace replay (JSON lines) | 14 |
| Fault-injection matrix | 61 |
| Telemetry integrity guard | 75 |
| Wave controller | 40 |
| Schema canonicalizer + SQL split | 34 |
| Migration rehearsals (real Postgres) | 93 |
| Hygiene + PR gate | 87 |

## Master Shift notes
- Forward-only migrations and the fencing rules are unchanged; these packages only read and verify.
- To use the guards live later, feed real snapshots into `quota_governor_v2.guard` and real lease traces
  into `chaos_forensics.verify_trace`; keep the simulated drills as the regression suite.
- Left open by order: this PR is not merged. Tracker sheet is updated by Gemini.
