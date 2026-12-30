# C4 mega handoff: control bridge, seven extended feeds, operator CLI, zero-PII exporter

Branch `feat/c4-mega-control-bridge-cli-export`, code commit `88cafe7222123315a7d224b687d7b9429ad3191f`
(45 files). PR left open, nothing deployed. PR #13 and every other worker's folder are untouched.

## Master Shift mount map
```
1. core_os -> api:       app = create_app(build_services(bridge, api.ports, api.schemas, api.errors))
2. feeds -> api:         app.include_router(create_extended_router(bridge))
3. api -> dashboard:     add "extended/(status|channel-validation|strikes|gate-matrix|rate-limits|watchdog|suppression)" to the GET list in apps/dashboard/src/lib/proxy.ts
```
`bridge = ControlBridge(database, ExternalPorts(...), a10_source=..., review_bind=(host, port))`. Ready-made adapters for
D2, D3, D4, D5, C1 and the outbox are in `control_bridge/worker_adapters.py`. The dashboard has no screens for the new
feeds yet: line 3 only lets them through.

## Needs a decision or another owner
1. **CLI transport.** Gate R12 forbids network imports in `core_os`, and `tools/check_pr_rules.py` was outside this scope,
   so API commands stop with `TRANSPORT_NOT_INSTALLED` (exit 3). `doctor` works. To switch the rest on: move
   `tests/control_bridge/http_wire.py` to `core_os/ops_cli/http_wire.py` and add
   `("core_os/ops_cli/http_wire.py", "urllib")` to `IMPORT_EXCEPTIONS`. Tried in a throwaway tree: works, gate passes.
2. **Channel pause is refused** (`CHANNEL_PAUSE_NOT_ENFORCED`). Neither UPE nor the shield reads a pause, so saving one
   would show "paused" while mail still goes out. It needs a check in UPE plus a table. The kill switch is real.
3. **Audit table.** Operator actions are stored in `branch_memories` under `_control_plane`, in the same transaction as
   the change. Insert-only by code, not by trigger. A migration with an append-only table should replace it.
   Approvals and onboarding live outside the database, so there the audit row follows the action.
4. **Root `requirements.txt` needs FastAPI** (`api/requirements.txt` from C2), or CI cannot collect these tests.
5. **Still without a source:** EAC lag and quota, adapter health, tenant-level suppression (no such column exists).
   They read "not connected". So do Neon usage, the provider sent check and the rest until the host app passes them in.

## What is where
| Path | Job |
|---|---|
| `control_bridge/service_aggregator.py` | core tables plus optional ports; no port = `connected: false` |
| `control_bridge/extended_feeds.py`, `feed_*.py`, `review_links.py` | the seven feeds, one envelope: `connected, code, generated_at, data` |
| `control_bridge/reconcile.py` | CONFIRM needs SENT, SAFE_ABORT needs NOT_SENT; fenced write equal to the inbound loop's |
| `control_bridge/extended_router.py`, `auth.py` | `/api/v1/control/extended/*`, same tokens, roles and error shape as C2 |
| `control_bridge/c2_ports.py`, `c2_people.py` | fills C2's service slots |
| `ops_cli/` | `python -m core_os.ops_cli`: overview, kill-switch, channels, reconcile, approvals, extended-status, doctor |
| `audit_export/` | aggregate snapshots, KV bulk entries (`ui:overview/gates/ops`, 900 s), flat mirror rows, `pii_guard` |

## Behaviour to know
- Channel files are VALID only when D4's validator agrees; without it a complete channel is UNVERIFIED.
- Strikes, limits and gate counts use the shield's own functions and ceilings. A test compares the numbers with the shield.
- Suppression rows show a second hash of the stored HMAC. Free text that is not a plain label shows as HIDDEN.
- Review links carry the token in the URL fragment, so it stays out of server logs. Asking for a link cancels the older token.
- The CLI reads the review token from `CONTROL_REVIEW_TOKEN`. `kill-switch` exits 1 if the change was saved but not pushed.
- `doctor` fails on this branch alone, because `api/` is not here. That is intended.

## Verification (local, PostgreSQL 16, after the last code change)
- `python -m pytest tests/control_bridge/ -q`: 359 passed, 0 failed, 0 skipped, 0 xfailed.
- `python -m pytest -q`: 610 passed, 0 failed, 0 skipped, 0 xfailed. `check_pr_rules.py` R1-R12 and `safety_lock.py` OK.
- All eleven open worker branches (D1-D5, C1-C5, this one) in a throwaway tree: no path conflicts, `doctor` PASS 23 of 23,
  1366 passed, 1 failed. The failure is known and not from here: C3's hygiene gate flags sample emails in D5's
  `test_adapters_inbound_security.py` lines 42-43. It has no finding in these files.
- In that tree the real C2 app ran on this bridge with real D2, D3 and D4 objects. The PR #13 dashboard loaded all six
  screens from it in Chrome at both sizes with no console error after sign-in. The CLI switched the kill switch.
- GitHub CI has not run (`[skip ci]`). The EAC worker suite was not run; nothing under `apps/` changed.
