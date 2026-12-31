# C4 ultra handoff: extended telemetry, pause enforcement, shift manifest, parity checks

Owner: IT Code Lab. Branch `feat/c4-ultra-marathon-telemetry-ui-ops`, code commit
`45acf59a39d7af0824ea160f3041e4f27986718e` (34 files). PR left open, nothing deployed. PR #13, PR #17 and every other
worker's folder are untouched.

## Master Shift mount map
```
1. pause -> sender:      upe = assert_guarded(GuardedUPE(db, eac, source=SqlPauseSource(db), events=SqlEventSink(db), branch_policy=...))
2. telemetry -> api:     ExternalPorts(channel_validator=lambda p: [str(x) for x in validate_channel(p)["problems"]], ...) in PR #17's bridge
3. api -> dashboard:     let extended/* through in apps/dashboard/src/lib/proxy.ts, then parity_checker.check(...) must say PASS
```
Before that: `python -m core_os.shift_manifest --patch | git apply --index`, after a person has read the network step.

## Decide at the shift
1. **Two packages now fill the C2 API.** Use C2's own `db_repositories` (PR of `feat/c2-mega-...`) for its nine screens:
   it has tables, tenant isolation and a real pause. Use PR #17 for the extended routes, CLI and doctor, not its
   `c2_ports.py`. That one stores the kill switch in the outbox only, and the pause guard reads C2's table.
2. **Set the kill switch to "off" once before the first send.** No row means unknown, and unknown blocks. A branch
   without a row in `tenant_branches` is blocked too.
3. **The manifest loosens gate R12** for two reviewed files, the CLI client and C1's storage client. Both change the same
   line, so they are one step. Read those two files first.
4. **The telemetry feeds overlap with PR #17, as the brief asked.** Mount one set. PR #17 already has the HTTP routes.
   New here: a complete YAML check, a freeze flag and strikes per region.

## Modules
| Path | Job |
|---|---|
| `extended_telemetry/` | seven feed builders, `pg_source.py` (rows), `feeds.py` (wired, one failing source stops one feed) |
| `pause_enforcement/` | `pause_gate.py` (decision), `pause_source.py` (C2's tables), `dispatch_guard_hook.py`, `event_sink.py` |
| `shift_manifest/` | patches for root requirements, gate R12 and test addresses; reads only |
| `dashboard_contracts/` | strict contracts, "not connected" answers, `parity_checker.py` |

## Behaviour to know
- **How a pause stops a send.** UPE asks its EAC client right before each send. The hook wraps that client, so UPE is
  unchanged and there is no second path. It also asks before authorizing. Held jobs return with `upe.retry()`.
- **Why not around `provider.send`:** UPE treats an error there as "maybe sent" and starts reconciliation.
- Blocks on: kill switch on or unknown, channel paused, tenant unknown, unreadable state, or a settled job of the same
  account that contradicts the provider's latest check. A "yes" that cannot be written to the audit is a "no".
- C2's database trigger stops a paused channel as well, but UPE reports it as `NEON_UNAVAILABLE`, and a branch without a
  tenant passes it. The guard gives the real reason and blocks that branch. Keep both.
- A pause that lands in the last moment, after the hook's answer and before the send, is caught by C2's trigger only up
  to the final transaction. A message already handed to the provider cannot be called back.
- Audit events go to `branch_memories` under `_pause_guard`, one row per decision, same id for the same decision.
- Region strikes are for display. The gates enforce strikes per account.
- `shift_manifest` replies NOT_HERE on this branch, because the other PRs are not merged.

## Verification (local, PostgreSQL 16, after the last code change)
- `python -m pytest tests/ultra_c4_ops/ -q`: 320 passed, 0 failed, 0 skipped, 0 xfailed.
- `python -m pytest -q`: 571 passed, 0 failed, 0 skipped, 0 xfailed. `check_pr_rules.py`: R1-R12 OK.
- All 18 pushed worker branches plus this one in a throwaway tree, with the manifest patch applied: no conflicts,
  R1-R12 OK, all three steps DONE afterwards, 3102 passed, 1 failed (next section).
- There, the guard ran on C2's real tables; the YAML check and D4's loader agreed on 6000 randomly damaged channels; gate,
  limit and suppression feeds gave the same data as PR #17; parity was OK everywhere except the dashboard routes (line 3).

## Found in other folders: blocks the public shift
D5 has already cleaned its sample emails. The hygiene gate still fails on eight database-URL or key samples of others.
They need their owners; the manifest covers email addresses only.
- D2: `core_os/wiring/config_loader.py:91`, `docs/handoffs/d2_mega_report.md:16`
- C1: `tests/dr_heartbeat_devm/test_heartbeat.py:26` (two), `:28`, `:214`
- D1: `tests/inbound_scheduler_broker/test_shift_readiness.py:49`
- D3: `tests/soak_chaos/test_migrations_verifier.py:86`

GitHub CI has not run (`[skip ci]`). The EAC worker suite was not run; nothing under `apps/` changed.
