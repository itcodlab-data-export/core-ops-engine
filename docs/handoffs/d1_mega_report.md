# D1-MEGA handoff - closed inbound loop, slot scheduler, HKDF broker, shift readiness

- Worker: D1-MEGA (parallel batch)
- Branch: `feat/d1-mega-inbound-scheduler-broker` (from `origin/main` at `d2da45d`)
- Code commit: `289089b` (this report is the next commit on the same branch)
- New suite: `python -m pytest tests/inbound_scheduler_broker/ -q` -> **132 passed, 0 failed, 0 skipped, 0 xfailed**
- Full suite (real Postgres 16): `python -m pytest -q` -> **383 passed, 0 failed, 0 skipped, 0 xfailed**
  (junit checked with `tools/assert_clean_junit.py`). `tools/check_pr_rules.py`: R1-R12 OK.
- Every commit carries `[skip ci]`. PR left open, not merged. PR #6 not touched.

## Files added (exclusive paths only)
| Path | Lines | What |
|---|---|---|
| core_os/inbound/event_processor.py | 99 | signed, deduped, skew-checked events; atomic state + outbox commit |
| core_os/inbound/event_handlers.py | 132 | the 6 event classes (REPLY, OPT_OUT, 5xx, 4xx 4h/24h/72h, SECURITY_ALERT, RECONCILED) |
| core_os/inbound/transactional_outbox.py | 150 | all-or-nothing outbox, idempotent consumer, retries, DLQ, monotonic mirror |
| core_os/scheduler/slot_scheduler.py | 137 | tenant fair-share, 10 API + 2 Worker, cooldowns, P1 >= 85 without starvation |
| core_os/scheduler/batch_claimer.py | 133 | Claim-All-Then-Close with BBC fencing, StaleWorkerError fail-closed |
| core_os/secrets_broker/hkdf_broker.py | 145 | HKDF per (tenant, channel, account, key_version), AES-256-GCM + AAD |
| core_os/secrets_broker/grant_and_rotation.py | 150 | one-time grants, batch rotation, redacted logger / errors |
| core_os/release_ops/shift_readiness.py | 124 | `python -m core_os.release_ops.shift_readiness` READY / BLOCKED report |
| core_os/release_ops/patterns.py, import_health.py | 156 | hygiene rules, static import check |
| core_os/{inbound,scheduler}/__init__.py | 54 | re-export the unchanged PR #1 modules (see below) |
| tests/inbound_scheduler_broker/*.py | 1183 | 132 deterministic offline tests |

## Notes for the Master Shift merge
- `core_os/inbound/` and `core_os/scheduler/` are packages, and a package wins over
  `core_os/inbound.py` / `core_os/scheduler.py` on import. Their `__init__.py` loads those PR #1
  files unchanged (as `core_os._inbound_v1` / `core_os._scheduler_v1`) and re-exports every
  name, so all old imports and all 251 older tests pass. At the shift, moving the PR #1 code
  into the packages and deleting the shims is the clean end state.
- Soft bounce: strikes 1-3 set the cooldown (+4 h, +24 h, +72 h); strike 4 suppresses.
- Batch claimer: a stale token stops the batch before that job's side effect; results of jobs
  that already ran are committed in the single commit; a stale token at commit writes nothing.
- Shift readiness on this branch today: BLOCKED with 1 finding, an internal domain in
  CLAUDE.md line 39, to sanitize before the public shift. Personal names are checked only
  through `SHIFT_DENY_TERMS` or `--deny-file` kept outside the repo; none found.
- Not touched: core_os/runtime/, STATE.md, CHANGELOG.md, pyproject.toml, .github/workflows,
  api/, apps/, channels/, other workers' folders.
