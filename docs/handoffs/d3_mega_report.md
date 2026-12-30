# D3-MEGA handoff: CORE-026 soak harness, Neon CU / EAC telemetry, migration guard

- Branch: `feat/d3-mega-soak-telemetry-chaos` (from `origin/main` d2da45d)
- Code commit: `f7276baa881028cb6da36a580c123840e5fc69fb` (this report is the commit after it)
- PR: open, not merged. CI skipped by design (`[skip ci]`). PR #5 untouched.
- Paths touched: `core_os/telemetry/`, `core_os/soak/`, `core_os/migrations_verifier/`, `tests/soak_chaos/`, this file.

## Tests (local, real PostgreSQL 16, fresh run after the final edit)
| Command | Passed | Failed | Skipped | xfailed |
|---|---|---|---|---|
| `pytest tests/soak_chaos/ -q` | 179 | 0 | 0 | 0 |
| `pytest -q` (whole repo) | 430 | 0 | 0 | 0 |

`python tools/check_pr_rules.py`: OK (R1-R12). Safety-locked files unchanged.

## 14-day soak scorecard (336 virtual hours, deterministic)
```
{"failing":[],"metrics":{"breaker_fail_open":0,"chaos_passed":16,"chaos_total":16,"critical_hours":0,
 "cu_fail_open":0,"deliveries":1289,"double_sends":0,"eac_fail_open":0,"final_wave_pct":50,"hours":336,
 "promotions":3,"suppressed_leaks":0,"unknown_leaks":0},"verdict":"GO"}
```
Waves: WAVE_2_5 at h47, WAVE_3_15 at h106, WAVE_4_50 at h163 (each after 48 clean hours).
Faults injected: crash after / before send, stale worker x2, TOCTOU opt-out x2, duplicate enqueue,
CU 75 / 85 / 95 % and missing CU, EAC stale watermark, EAC quota exhausted, 429 and 401 breakers.
NO_GO proof: each injected defect gives the exact codes —
skip_idempotency / blind_retry_unknown -> INV_DOUBLE_SEND; skip_suppression_recheck -> INV_SUPPRESSED_LEAK;
ignore_cu_guard -> INV_CU_FAIL_OPEN (each also INV_CHAOS_PASS_RATE); a run under 336 h -> INV_SOAK_DURATION;
missing / NaN metric -> INV_TELEMETRY.

## Modules
- `telemetry/cu_budget_guard.py`: Neon Free 100 CU-h + 1 GB; NORMAL / TIER_1_THROTTLE / TIER_2_CONSERVE /
  TIER_3_HARD_STOP; missing / NaN / negative = hard stop; rolling monthly usage.
- `telemetry/eac_quota_guard.py`: Workers Free daily requests, ALERT under 5 % left, HARD_STOP at 1 % left;
  watermark HOLD when missing, stale (> 120 s) or ahead of the clock.
- `telemetry/idle_zero_poll.py`: idle window verifier + live `pg_stat_activity` count (proved 0 open
  connections after Claim-All-Then-Close on real Postgres).
- `telemetry/metrics_collector.py`: numeric-only, enum-coded, zero-PII snapshot for the control overview.
- `soak/wave_gate.py`, `sim_core.py`, `soak_runner.py`, `chaos_checks.py`, `release_scorecard.py`.
- `migrations_verifier/sql_split.py`, `double_apply_checker.py`, `rollback_boundary_guard.py`.

## Notes for integration
- The 336 h soak models the Neon side inside `core_os/soak/sim_core.py` (the real tables run on Neon's own
  `now()`, which a virtual clock cannot drive). It uses the real `InMemoryEAC`, `idempotency_key` and `Job`.
  The real UPE is chaos-tested on Postgres in `tests/soak_chaos/test_core_live_chaos.py` (crash ->
  reconciliation, stale worker, TOCTOU opt-out, stale watermark, CU 95 %): all zero invariants hold.
- The PR #1 claim guard (`core_os/cu_guard.py`) already stops new claims at 85 %, so it stays the stricter
  one; a test pins that the new budget guard never loosens it. Not yet wired into the API (no `api/` edits).
- Workers Free daily request figure is a default constant; confirm it against the live account before deploy.
