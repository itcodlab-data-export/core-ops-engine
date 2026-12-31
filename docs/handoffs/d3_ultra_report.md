# D3-ULTRA report: multi-region failover drills, adaptive quota governor, migration guard

Branch `feat/d3-ultra-marathon-chaos-rehearsal`, cut from `origin/main` (PR #1 execution core + Shield).
PR #5 and PR #18 are untouched and nothing is imported from their branches.
Paths touched: `core_os/chaos_drills/`, `core_os/quota_governor/`, `tests/ultra_d3_chaos/`, this file.

## What was built

| Module | Lines | Purpose |
|---|---|---|
| chaos_drills/topology.py | 47 | Simulated regions, witnesses, links, partitions, crashes |
| chaos_drills/authority.py | 100 | Quorum lease authority (majority, strictly higher epoch) + fenced delivery ledger |
| chaos_drills/drill.py | 131 | Deterministic drill runner + invariant scoring |
| chaos_drills/scenarios.py | 67 | 8 named drills + 2 injectable defects |
| chaos_drills/pg_drill.py | 109 | Real Postgres failover drill: mbc fencing + UPE + EAC behind region links |
| chaos_drills/sql_split.py | 73 | Statement splitter ($$ bodies, quotes, comments), tx-control detector |
| chaos_drills/schema_fingerprint.py | 40 | SHA-256 fingerprint of tables, columns, constraints, indexes, triggers, functions |
| chaos_drills/migration_guard.py | 135 | Static scan, double-apply verifier, rollback-at-every-boundary verifier, checksum drift |
| chaos_drills/rehearsal.py | 39 | One-call GO / NO_GO over the offline drills and quota sims |
| quota_governor/telemetry.py | 55 | Sample + validation (missing, NaN, inf, negative, gap, time backwards, non-monotonic) |
| quota_governor/governor.py | 101 | Adaptive governor on top of main's `cu_guard` 75/85/95 + EAC budget + projection + hysteresis |
| quota_governor/simulator.py | 118 | Month-long hourly guard simulator, 6 scenarios, fault injection |

## Drill results (seeds 1-5, 200 jobs, 2 regions, 3 witnesses, lease 1 s)

| Drill | Verdict | Double dispatch | Single-writer violations | Notes |
|---|---|---|---|---|
| clean_failover | PASS x5 | 0 | 0 | epoch 1 -> 2 after primary crash |
| symmetric_split_brain | PASS x5 | 0 | 0 | minority side stops; majority side takes over |
| split_brain_clock_skew | PASS x5 | 0 | 0 | 8 zombie writes, all fenced (5 stale-epoch + 3 duplicate refusals), writer steps down |
| asymmetric_partition | PASS x5 | 0 | 0 | region-a cut from all witnesses |
| flapping_partition | PASS x5 | 0 | 0 | up to 15 epochs, all monotonic |
| witness_quorum_loss | PASS x5 | 0 | 0 | 2/3 witnesses down = zero deliveries (fail closed) |
| ledger_partition | PASS x5 | 0 | 0 | region-a waits, nothing lost |
| total_isolation | PASS x5 | 0 | 0 | no writer after the cut (incomplete by design) |

Defects are caught: `quorum_disabled` FAILs split_brain, clock_skew and flapping on every seed
(two regions in one epoch); `fencing_disabled` FAILs clock_skew on every seed (double dispatch).
Rehearsal gate: **GO** (40/40 drill runs PASS, 4/4 defects caught, 6/6 quota sims PASS).

Real Postgres drill (`pg_drill.run_failover_drill`): authorize in region-a -> partition from EAC ->
dispatch HOLD `EAC_UNAVAILABLE` -> fenced re-queue -> region-b claims (higher fencing token) ->
region-b ACCEPTED -> heal -> region-a's stale permit and stale write both `StaleWorkerError`.
1 provider delivery, 1 idempotency row. Concurrent regional claims never share a job.

## Quota governor results (720 h month, Neon 100 CU-h, EAC 100k requests/day)

| Scenario | Verdict | Final CU | Guard-only 75/85/95 crossing hour | Adaptive first SOFT_STOP |
|---|---|---|---|---|
| steady_light | PASS | 84.2 % | 607 / 714 / - | never |
| heavy_month | PASS | 85.1 % | 274 / 331 / - | 494 |
| eac_flood | PASS | 5.2 % | 15 / 19 / - (EAC driven) | 19 |
| telemetry_faults | PASS | 85.0 % | 294 / 353 / - | 511; 7/7 faults HARD_STOP + 15 recovery holds |
| idle_burn_to_hard_stop | PASS | 95.1 % | 399 / 454 / 545 | 484, HARD_STOP 575 |
| late_spike | PASS | 88.2 % | 578 / 657 / - | 657 |

Invariants on every scenario, seeds 1-8, adaptive on and off: 0 claims while SOFT_STOP / HARD_STOP,
every faulted sample HARD_STOP, final CU below 100 %. Levels match `core_os.cu_guard.evaluate` on a
300-point grid and match real `mbc.claim_batch` batch sizes on Postgres.

## Migration guard results (real `migrations/`, read-only)

- Static scan: 001 (28 statements) and 002 (13 statements) clean: forward-only, IF NOT EXISTS /
  OR REPLACE, no transaction control inside a file (the plpgsql `BEGIN` is correctly ignored).
- Double apply: 3 passes, 1 identical fingerprint, schema_migrations rows unchanged, canary row kept.
- Rollback: failure injected at all 41 statement boundaries, 0 partial objects left.
- Incremental apply == bulk apply fingerprint. Checksum drift, ghost and missing versions detected.

## Tests

- `pytest tests/ultra_d3_chaos/ -q`: 188 passed, 0 failed, 0 skipped, 0 xfailed.
- `pytest -q` (local Postgres 16): 439 passed, 0 failed, 0 skipped, 0 xfailed (main had 251).
- `python tools/check_pr_rules.py`: R1-R12 OK. Safety-locked files untouched.

## Simulated, not live

- Multi-region is simulated: main runs one Neon region and one EAC; the witness quorum, network
  partitions and fenced ledger exist only inside `chaos_drills/`. The Postgres drill models a
  region partition as an EAC link cut over the one real database.
- Neon CU and EAC request telemetry are simulated samples; no live Neon or Cloudflare API is called.
- EAC daily budget uses 100k requests/day as a configurable default.
- No commits run CI (`[skip ci]`); verification was local.
