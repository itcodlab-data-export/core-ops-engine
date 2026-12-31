# C3-ULTRA handoff: hardened KV worker, hygiene scanner v2, public CI template

Branch `feat/c3-ultra-hygiene-and-ci-hardening`, code commit `2cb02906f3e2611c60a7bf33e5e8f3d4a5001ddc` (this report is the commit after it).
Not merged, nothing deployed. PR #7 and the three legacy files were not touched.

## Test results (local, after the last code edit; GitHub CI has not run)
| Check | Passed | Failed | Skipped |
|---|---|---|---|
| `apps/kv-cache-worker` vitest (131 from PR #7 + 271 new) | 402 | 0 | 0 |
| `apps/eac-worker` vitest | 31 | 0 | 0 |
| `pytest tests/hygiene_v2/` | 203 | 0 | 0 |
| full `pytest -q`, real Postgres | 454 | 0 | 0 |
| full `pytest -q` in strict mode on a sanitized clean export | 454 | 0 | 0 |

0 xfailed. `tsc --noEmit` clean in both workers. `tools/check_pr_rules.py`: R1-R12 OK. The one pytest warning lists the
known private leaks below. actionlint accepts the CI template.

## 1. apps/kv-cache-worker
- The PR #7 files are here byte for byte, because `main` does not have them yet. Merging both PRs gives no conflict.
- New deploy entry `src/hardened.ts`: authority path 403, then non-GET 405, then not internal 403, then not configured
  503, then the cache read. `POST /revalidate` stays 403. Refused requests never touch KV.
- Internal only: the caller must use the host `kv-cache.internal` over a service binding. Checked with two local
  workers: through the binding it answers, directly it is 403.
- `KV_NAMESPACE_ID` must be 32 lower-case hex digits; missing, placeholder or filler gives 503 `not_configured`.
- Deploy only this way: `KV_NAMESPACE_ID=<id> node scripts/render-deploy-config.mjs`, then
  `npx wrangler deploy -c dist/wrangler.deploy.json`. The script writes nothing unless the config has no public URL, no
  route, and exactly one KV binding. **Do not use `npm run deploy`:** it still points at the unguarded PR #7 entry.

## 2. tests/hygiene_v2
- `rules.py`: tokens, database URLs, emails, production domains (hashed), live hosts, Google file IDs, private files,
  unanchored folders in the root `.gitignore`. `gate.py`: the exact known leaks; strict mode ignores that list.
- `manifest.py` + `patch_manifest.json`: the read-only patch plan.

### Patch plan (applied nowhere yet)
| File | Line | Change |
|---|---|---|
| `CLAUDE.md` | 39 | real domain -> `core-ops.example` |
| `core_os/inbound.py` | 137 | real domain -> `core-ops.example` (stored source label) |
| `tests/test_core007_inbound_outbox.py` | 113 | same new label, so code and test stay equal |
| `.gitignore` | 34, 35 | `dumps/` -> `/dumps/`, `backups/` -> `/backups/` |

`.gitignore` was added to the plan because strict mode fails without it: `backups/` hides `core_os/backups/` (PR #8) from
`git add`, so new files there can be left out silently.

## 3. docs/ci-templates/public-ci-hardened.yml
- Use this instead of `public-ci.yml` from PR #7, whose dashboard job expects a script the real dashboard does not have.
- Require one check, `ci-gate`. It needs every job to succeed; a skipped dashboard keeps it red.
- The dashboard job follows the real layout of PR #13 and PR #12. Its steps were run by hand on a merged copy: tsc clean,
  85 vitest passed, build OK, 92 E2E passed (with the installed Chrome instead of the downloaded Chromium).

## 4. Master Shift notes
1. Merge the PRs, then export: `git archive HEAD | tar x -C <new empty folder>`. Never push this repo's history: its
   commits carry a personal email.
2. `python -m tests.hygiene_v2.manifest apply <folder>`. It refuses a git checkout and changes all files or none.
3. Activate the CI template in the export, then make one fresh commit with a noreply author.
4. Read `CLAUDE.md` and `STATE.md` by hand first: they name private repos and plans, which no scanner rule covers.

## 5. Findings for the integrator (trial merge of all 26 open PRs, 0 conflicts)
- **The PR #7 gate (`tests/hygiene/`) will fail after merge** on harmless test values from PRs #14, #15, #16, #18 and #26.
  The v2 gate passes on the same merged copy. Drop `tests/hygiene/` when both are merged; v2 covers it.
- Merged full pytest: 5471 passed, 4 failed, with the PR #7 gate left out. None of the 4 is in C3 files:
  - `test_shift_readiness.py::test_this_repository_imports_are_healthy` (PR #15): `core_os/dr_storage/wire.py:68,70`
    (PR #16) imports a client that is deliberately not activated yet.
  - `test_ssrf_and_network_isolation.py::test_only_the_eac_client_can_reach_the_network` (PR #23): does not know
    `core_os/ops_cli/asgi_probe.py` (PR #17).
  - `test_auth_and_injection_guards.py::test_every_sql_statement_is_a_constant` (PR #23): the test itself crashes, line 164.
  - `test_reaper.py::test_real_child_process_is_killed_and_reaped` (PR #6): also fails on its own branch in this sandbox;
    the cause was not investigated.
