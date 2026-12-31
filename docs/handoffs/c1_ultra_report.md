# C1-ULTRA handoff: shift planner, DR policy, health reconciler, artifact manifest

Branch `feat/c1-ultra-marathon-dr-shift-ops`, from `main`. PR #8 and PR #16 are untouched. The commit SHA is in the PR,
because a file cannot hold the SHA of its own commit.

## Modules
| Path | Job |
|---|---|
| `core_os/shift_orchestrator/` | merge order, overlaps, .gitignore patch, dependency scan, hygiene check |
| `core_os/dr_policy_engine/` | storage mode, retention window, prune freeze, break-glass guard and trail |
| `core_os/health_reconciler/` | numbers-only digest, pull request readiness flags |
| `core_os/artifact_manifest/` | reproducible SHA-256 index |
| `tests/ultra_c1_dr_shift/` | test suite |

These are library modules and two read-only commands. Nothing calls them yet: PR #16's jobs do not use the policy
engine or this digest until someone wires them in.

## Tests (local, PostgreSQL 16)
| Run | Passed | Failed | Skipped | Xfailed |
|---|---|---|---|---|
| `pytest tests/ultra_c1_dr_shift/ -q` | 164 | 0 | 0 | 0 |
| `pytest -q` on this branch | 415 | 0 | 0 | 0 |

GitHub CI has not run (`[skip ci]`). The EAC worker suite was not run; `apps/` is unchanged.

## Trial merge of the 16 PRs open before this one (local copy only, 31 December 2026 IST)
No file is shared between any two PRs, and every merge was free of conflicts. Order from `merge_planner`:

`#4, #5, #6, #7, #8, .gitignore patch, #9, #10, #11, #12, #13, #14, #15, #16, #17, #18, #19`

`fastapi`, `httpx` and PyYAML (with what they pull in) were added by hand for this run. The rules gate passed at every
step. All Python tests passed up to #13. From #14 one test fails, and from #16 two.
**Final state: 2,211 passed, 2 failed.** This branch adds 164 passes and no new failure.
Node, Playwright and Worker suites were not run.

## Master Shift checklist
1. With #11: add the lines of `api/requirements.txt` to the root `requirements.txt`. Without them test collection stops
   at `No module named 'fastapi'`. #12 also imports `uvicorn`, which is in the same file.
2. Straight after #8, change `.gitignore` line 35:
   ```diff
   -backups/
   +/backups/
   ```
3. PR #7's leak gate, `test_every_tracked_file_is_publishable`, refuses made-up sample values in these files. Split the
   strings or use reserved names:
   - #14: `core_os/wiring/config_loader.py:91`, `docs/handoffs/d2_mega_report.md:16`,
     `tests/wiring_compliance/test_suppression_sync.py:65`
   - #15: `tests/inbound_scheduler_broker/test_shift_readiness.py:49`
   - #16: `tests/dr_heartbeat_devm/test_heartbeat.py:26`, `:28` and `:214`
   - #18: `tests/soak_chaos/test_migrations_verifier.py:86`
4. PR #15's `test_this_repository_imports_are_healthy` refuses the import of `stdlib_http` in
   `core_os/dr_storage/wire.py`. Activation step 2 in `c1_mega_report.md` adds that file; do it together with #16.
5. #14 adds a package named like `core_os/compliance.py`, and #15 does the same for `inbound.py` and `scheduler.py`.
   The packages take over those imports, then load the old file and re-export it. **Do not delete the old files.**
6. Run full CI once on the merged result. No open PR has a CI run today, so every one is flagged `CI_NOT_RUN`.
7. Before the repo is made public: the hygiene check reads current files only. Commit history also holds author names and
   email addresses, so publish from a fresh history. Name checks in #13 and #16 contain the name they search for.

## DR policy
- No R2 settings at all: `DRIVE_ONLY_4SLOT`, 90-day archive off, nothing pruned. Partly set R2 is an error.
- **Four slots at 48 h cover 6 to 8 days, not a constant 8.** Right after a slot is overwritten the oldest set is 6 days
  old; it reaches 8 days just before the next run.
- Break-glass is off by default. `authorize` writes the trail entry first and gives a 60-minute grant. It refuses while a
  root key is loaded. Keep the latest head value elsewhere: without it, entries cut from the end go unnoticed.
- If a crash leaves `<trail>.lock` behind, break-glass stays refused until a person removes that file.

## Commands
```
python -m core_os.shift_orchestrator.merge_planner PLAN.json .gitignore
git ls-files -z | python -m core_os.shift_orchestrator.hygiene_precheck
```
