# C3-WAVE-2 handoff: cache writer, deploy guard, export forensics

Owner: Core Ops. Branch `feat/c3-wave2-cache-writer-export-forensics`, code commit `c16d8643a13891f515e03bbfe0a12939af2777ee`
(this report is the commit after it). PR left open. No other PR and no legacy file was changed; nothing was deployed.

## Result
- All four failures are explained and have a tested fix. **Failure 4 is a real bug in PR #6, not a bad test.**
- Trial merge of all 30 open PRs (#4 to #33) plus this branch, with the four fixes and `tests/hygiene/` retired:
  **6645 passed, 0 failed.** Without the fixes three of the four fail every time; the fourth fails at random.
- A sanitized single-commit export of that merge scored GO on all 17 checks. The private tree scores NO_GO, as it should.

## Tests (local, PostgreSQL 16; GitHub CI has not run)
| Run | Passed | Failed | Skipped | Xfailed |
|---|---|---|---|---|
| `pytest tests/ultra_c3_wave2/ -q` | 591 | 0 | 0 | 0 |
| `pytest -q` on this branch | 842 | 0 | 0 | 0 |

`tools/check_pr_rules.py`: R1-R12 OK.

## Root causes and fixes
The exact diffs are in `core_os/public_export_verifier/fix_manifest.json`. They are made for the merged tree.

| | Failing test | Cause | Fix at the Master Shift |
|---|---|---|---|
| 1. PR #15 with #16 (and #17) | `test_shift_readiness.py::test_this_repository_imports_are_healthy` | `core_os/release_ops/import_health.py:84` reports every missing module. `core_os/dr_storage/wire.py:68` and `core_os/ops_cli/wire.py:70` import a network client that is left out on purpose, inside `try/except`, and fail closed without it. | In `import_health.py`, accept a missing module when its own `except` names the import error. No network client is switched on. |
| 2. PR #23 with #17 | `test_ssrf_and_network_isolation.py::test_only_the_eac_client_can_reach_the_network` | Line 38 (39 in PR #31) allows only `eac.py`. `core_os/ops_cli/asgi_probe.py:4` imports `asyncio`; it runs the app in memory (`status_of`, line 32) and opens no connection. | Add `asgi_probe.py` to the pinned set. Only `eac.py` may still build a request. |
| 3. PR #23 crash | `test_auth_and_injection_guards.py::test_every_sql_statement_is_a_constant` | Line 164, `IndexError: list index out of range`: it reads `n.args[0]`, but `core_os/backups/sinks.py:83,93,100` (PR #8) call `execute()` without arguments. Behind the crash, the list on line 168 is out of date. | Add `and n.args` on line 163. List `migration_guard.py` (PR #25), `dev_memory.py` (PR #10) and `connection_pool.py` (PR #20). I read all five statements: repo files or constant clauses, values bound. |
| 4. PR #6 alone | `test_reaper.py::test_real_child_process_is_killed_and_reaped` | `core_os/runtime/reaper/process.py:65`. `waitpid` answers 0 while the child is still exiting. If it becomes a zombie before the next call, `reap()` says True although nothing was collected. The task is forgotten and the zombie stays. | `return pid == self.pid`. The next tick collects it. |

Failure 4 in numbers: `reap()` called in a tight loop left a zombie in 1027 of 2000 runs, and in 0 of 2000 with the fix. The
test itself passes most of the time, so it would turn CI red at random.

**Two ways to fix failure 1.** PR #33 solves it by switching both network clients on and widening rule R12. PR #32 found that
the clients need changes first (proxy variables, https only, answer size). The fix here needs neither. Pick one way; the
scorecard accepts both.

PR #33 also has patches for failures 2 and 3. Apply either set, not both. Failure 4 is only fixed here.

## PR #7 to hygiene_v2 cutover
1. Merge PR #30 first, then remove `tests/hygiene/__init__.py`, `tests/hygiene/scanner.py`,
   `tests/hygiene/test_public_repo_hygiene.py`. Nothing else imports them.
2. Use `docs/ci-templates/public-ci-hardened.yml`; `public-ci.yml` still calls the old gate.

Proof: v2 passes on the head of each open PR (#4 to #33) and on the merge, where v1 fails on harmless test values. The leak
samples, private file names and safe texts from v1's own tests give the same answer in v2 (50 of 50 cases run).

## Deploying the KV worker
Run from `apps/kv-cache-worker`. **Never `npm run deploy`:** it deploys the unguarded entry.
1. `node scripts/render-deploy-config.mjs` with `KV_NAMESPACE_ID` set.
2. Record the worker's answers and check them with `core_os/kv_deploy_guard/deploy_preflight.py`. GO needs a safe config, one
   service binding in the caller, `POST /revalidate` = 403 (and the other 34 answers) from the same source text, and the exact
   command.
3. `npx wrangler deploy -c dist/wrangler.deploy.json`.

Tried offline with the real PR #30 worker: its rendered config with a made-up id gives GO, the older `wrangler.toml` with
`npm run deploy` gives NO_GO.

## Modules
| Package | Files |
|---|---|
| `core_os/kv_cache_writer/` | `snapshot_schema`, `pii_and_secret_scrubber`, `patterns`, `store`, `writer_client`, `invalidation_planner`, `errors` |
| `core_os/kv_deploy_guard/` | `config_validator`, `contract_check`, `command_policy`, `deploy_preflight` |
| `core_os/public_export_verifier/` | `snapshot`, `domains`, `fix_manifest` (`.py`, `.json`), `patch_spec_validator`, `export_scorecard` |

All are offline and under 150 lines. The real PR #30 worker served three snapshots made by the writer unchanged.

## Limits
- **Run one cache writer only.** KV has no compare-and-set, so two writers at the same moment cannot be ordered.
- No KV client is included, and nothing builds snapshots from live data yet. If the API adds a top-level field, the writer
  refuses the snapshot until `snapshot_schema.py` knows it.
- The scrubber blocks when unsure. A job reference with ten or more digits, for example, counts as a phone number.
- The scorecard does not judge prose. `CLAUDE.md` and `STATE.md` name private repos and plans: read them before the export.
- PR #31 conflicts with #11, #13 and #23 in 8 files. The trial merge took the PR #31 version, as its report asks.
- PR #18, `tests/soak_chaos/test_idle_zero_poll.py`, is unstable: it failed 3 of 25 repeats here. PR #33 describes the cause.
  It passed in the final run, but it can turn CI red at random.
