# C1-SHIFT-V2 handoff: rehearsal of PR #4 to #32, fix patches, wiring adapters

Branch `feat/c1-master-shift-rehearsal-v2`, from `main`. No other PR was changed or merged. The commit SHA is in the PR,
because a file cannot hold the SHA of its own commit.

## Result
**All 29 open PRs (#4 to #32, so #20 to #24 included) merge in number order, and with the fixes below every Python test
passes: 6,108 passed, 0 failed, 0 skipped, 0 xfailed.** That run includes the 272 tests of this branch. It happened in a
throwaway local copy on 31 December 2026 (IST) with PostgreSQL 16. The two failures of the previous rehearsal are gone.

- After each step up to #31 the rules gate and the affected suites were run too, and passed. The full suite ran after #31
  (5,850 passed) and after #32.
- Not run: dashboard, KV worker and Playwright suites on the final state. The EAC worker suite passed (31) at PR #28.
- GitHub CI has not run on any open PR (`[skip ci]`). Run it once on the merged result.

## The fixes
Each belongs in the same step as the merge named here, so `main` never fails in between.

| # | With PR | File and line | Change |
|---|---|---|---|
| 1 | #11 | `requirements.txt` | add `fastapi`, `pydantic`, `uvicorn`, `httpx` lines from `api/requirements.txt` |
| 2 | #8 | `.gitignore:35` | `backups/` becomes `/backups/` |
| 3 | #16 | `core_os/dr_storage/wire.py:68` imports `stdlib_http` | move `tests/dr_heartbeat_devm/stdlib_http.py` to `core_os/dr_storage/`, add it to `IMPORT_EXCEPTIONS` in `tools/check_pr_rules.py:66`, fix one test import |
| 3b | #17 | `core_os/ops_cli/wire.py:70` imports `http_wire` | same for `tests/control_bridge/http_wire.py` |
| 4 | #14 | `core_os/wiring/config_loader.py:91`, `docs/handoffs/d2_mega_report.md:16`, `tests/wiring_compliance/test_suppression_sync.py:65` | split made-up values |
| 4 | #15 | `tests/inbound_scheduler_broker/test_shift_readiness.py:49` | same |
| 4 | #16 | `tests/dr_heartbeat_devm/test_heartbeat.py:26`, `:28`, `:214` | same |
| 4 | #18 | `tests/soak_chaos/test_migrations_verifier.py:86` | same |
| 4 | #26 | `tests/d1_5wave_hardening/test_pre_shift_audit.py:59`, `:151`, `test_retry_dlq.py:136` | same |
| 5 | #23, #25, #31 | `tests/security_chaos/test_ssrf_and_network_isolation.py:38` (`:39` in #31), `test_auth_and_injection_guards.py:163`, `:168` | update the pinned module lists |

- **Fix 3 and PR #15.** #15's test fails when a client is imported but absent, so nothing breaks at #15 itself. The planner
  puts #16 straight after #15 and wires the client in that step.
- **Fix 4** keeps every Python value and syntax tree identical.
- **Fix 5 is new.** PR #23 pins which modules may use the network or build SQL, as `main` was before the shift. The SQL
  test also crashed on Drive calls named `execute()` that have no positional argument.

**A person must read fixes 3, 3b and 5 before they go in: they widen security guards.** The reviewed modules and the reason
for each are listed in `core_os/shift_rehearsal_v2/guard_pins.py`. A module that is not listed stops the fix.

## Merge order
`#4` to `#32` by number. #32 arrived last and was merged on top; it needs no fix. Three things to know:
- #30 carries unchanged copies of PR #7's files: no conflict.
- **#31 carries newer versions of files from #11, #13 and #23 and gives 9 conflicts. Take the version of #31 for all 9**, as
  its own report says, then apply fix 5 again.
- PR #22 has a similar tool, `core_os.shift_manifest`. Use one of the two, not both. This one also covers fixes 2, 4 and 5.

## How to use it
After each merge, or once at the end:
```
python -m core_os.shift_rehearsal_v2.rehearse > shift-fixes.patch
git apply --index shift-fixes.patch
```
It prints a patch and changes nothing itself. No output means nothing is left to fix. It runs from a checkout that has this
branch's folder; pass the target checkout as the argument while this PR is not merged.

## Wiring adapters (`core_os/dr_wiring_adapters/`)
- Four hooks (`mode_selector`, `break_glass_audit`, `digest_builder`, `manifest_builder`) load PR #24's modules. Without
  them they answer `not_connected`. In the rehearsal all four connected.
- Retention is reported as 6 to 8 days. Any other window disconnects storage.
- Archive and deletion are called only with R2 and Drive fully set and a network client in place. Otherwise 0 changes.
- `allow_missing_root` is False by default. True needs a reason, a trail file and a recorded grant.
- **PR #16's jobs do not call the adapters yet.** `backup_job.py` and `digest_job.py` were outside the allowed paths. Until
  they do, `backup_job.py` keeps its own rule: no R2, no archive.

## Tests of this branch (local, PostgreSQL 16)
| Run | Passed | Failed | Skipped | Xfailed |
|---|---|---|---|---|
| `pytest tests/shift_rehearsal_v2/ -q` | 272 | 0 | 0 | 0 |
| `pytest -q` | 523 | 0 | 0 | 0 |

## Known unstable test
PR #18, `tests/soak_chaos/test_idle_zero_poll.py:61`: failed 3 of 40 repeats. PostgreSQL sometimes still lists a session just
after it was closed. The test should wait briefly; it can turn CI red at random. Not changed here.
