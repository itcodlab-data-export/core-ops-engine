# C4 Master Shift report: parity manifest, hygiene ledger, network audit

Owner: IT Code Lab. Branch `feat/c4-master-shift-parity-and-hygiene`, code commit
`ee278ea9af8015dc817cde913dc85c4101eb8fab` (14 files). PR left open. No other PR, root file or workflow was changed.
The working list is `docs/handoffs/c4_shift_parity_manifest.md`.

## Result
1. **Hygiene:** the eight findings of the trial merge are confirmed and none is a real secret: two in D2 (PR #14), four in
   C1 (PR #16), one in D1 (PR #15), one in D3 (PR #18). PR #26 (D1) has added three of the same kind since then.
2. **Network:** neither file should be activated as it is.
   - CLI (PR #17): one change. A proxy variable on the machine sends the token to that proxy over plain http.
   - Storage (PR #16): three changes. Ignore proxy variables, allow https only, limit the answer size.
3. **Feeds:** PR #17 and PR #22 agree on all seven names, and PR #17 serves them on the expected routes.
4. **Pause:** PR #22's gate gives the expected answer in all 108 combinations of facts; exactly one may send.
5. **Go-live order:** seven steps. The kill switch comes last and goes off once.

| Hygiene finding | Where |
|---|---|
| H1, H2 | `core_os/wiring/config_loader.py:91`, `docs/handoffs/d2_mega_report.md:16` |
| H3, H4, H5, H6 | `tests/dr_heartbeat_devm/test_heartbeat.py:26` (two), `:28`, `:214` |
| H7 | `tests/inbound_scheduler_broker/test_shift_readiness.py:49` |
| H8 | `tests/soak_chaos/test_migrations_verifier.py:86` |

## Verification (local, PostgreSQL 16)
- `python -m pytest tests/c4_shift_parity/ -q`: 258 passed, 0 failed, 0 skipped, 0 xfailed.
- `python -m pytest -q`: 509 passed, 0 failed, 0 skipped, 0 xfailed. `check_pr_rules.py`: R1-R12 OK.
- Rehearsal in a throwaway tree: the branches of the 26 PRs #4 to #29, this one, the 11 replacements, the network changes and
  PR #22's manifest patch. No merge conflict, R1-R12 OK, C3's hygiene gate passes, 5529 passed, 2 failed.
- **Not in the rehearsal: PR #30 and PR #31.** They carry copies of files from #7 and from #11, #13 and #23, so a plain patch
  does not apply. PR #30's copies are identical. PR #31 changes seven of the #11 and #13 files; its version is the one to keep.

## The two failures, both tests of PR #23 (C5)
They describe main as it is today and break as soon as other PRs are merged, also without this branch. C5 should widen them.
- `test_only_the_eac_client_can_reach_the_network` allows `eac.py` only. It also meets the two clients above and
  `asgi_probe.py` (PR #17), which imports `asyncio` and opens no connection.
- `test_every_sql_statement_is_a_constant` crashes on an `execute()` without arguments in `core_os/backups/sinks.py` (PR #8).
  After that it would name `chaos_drills/migration_guard.py`, `cluster/dev_memory.py` and `db_repositories/connection_pool.py`.
  I did not review the SQL in those three.

## Modules in `core_os/shift_parity_guard/`
| File | Job |
|---|---|
| `hygiene_ledger.py` | findings, replacements, and whether a tree still has them |
| `ownership_map.py` | one owner per surface |
| `feed_parity.py` | seven feed names and routes in four files |
| `network_audit.py` | seven checks per network file; approval only by a person, for exact bytes |
| `pause_contract.py` | the 108 answers a pause gate must give |
| `activation_checklist.py` | the go-live order |

Everything is read-only. On this branch alone the command exits 1, because the other PRs are not merged.
GitHub CI has not run (skip mark). The EAC worker suite was not run; nothing under `apps/` changed.
