# C4 handoff: CORE-024, control dashboard

Branch `feat/c4-control-dashboard-ui`. Paths touched: `apps/dashboard/` and this file.
Not merged, nothing deployed.

## Before merging or deploying
1. **C2 has no real services plugged in yet**, so against today's `api/` every screen shows "not connected yet".
   The dashboard shows that state; it never fills in values of its own.
2. **CI does not cover this app.** `.github/workflows/` is outside C4 paths. The integrator should add a job:
   `npm ci`, `npx next typegen`, `npx tsc --noEmit`, `npm run build`, `npm test`. GitHub CI has not run (`[skip ci]`).
3. `NEXT_PUBLIC_CONTROL_API_URL` is read at **build** time. Rebuild after changing it.

## How it talks to the API
C2 needs a bearer token and sets no CORS, so the browser cannot call it directly:
`browser -> /api/v1/control/* on the dashboard -> NEXT_PUBLIC_CONTROL_API_URL/api/v1/control/*`.
- The operator signs in with a C2 token. It is checked against the API and kept in an HttpOnly, SameSite=Strict
  cookie for 8 hours (Secure on https). Page scripts cannot read it. The dashboard server holds no token of its own.
- The bridge passes on only the 11 agreed method + path pairs, refuses writes from another origin, follows no
  redirects and caps bodies at 16 KB.
- Behind a reverse proxy, it must set `x-forwarded-proto` and `x-forwarded-host` (or keep `Host`) itself.

## Contract check against C2
`src/lib/contract.ts` was written from `api/models/*.py` on `feat/c2-control-plane-api` as pushed on 2026-12-31. All
six screens and one write of each of the five kinds were run in Chrome against the real `create_app()` with C2's own
in-memory test ports. Responses are validated at run time: a wrong or missing field shows an error naming that field.

Asked for in the brief but not in C2's contract, so not shown as live data:
| Item | What the screen does |
|---|---|
| Validity of the 3 YAML files | Lists the files, says the API does not report their state |
| Strike count per account | Shows the ladder and the account's cooldown end |
| Live pass / block per gate layer | Shows enforced or declined per layer |
| Used amount per rate limit | Shows ceilings only |
| Tailscale review page address | Shows the one-time token, no link |
| Suppressed contact rows, watchdog probes | Shows totals and version; state, reason and last heartbeat |

## Behaviour to know
- Kill switch: stopping needs a reason; allowing again also needs `RESUME` typed. The stop button stays available
  when the overview cannot be read. An UNKNOWN switch is shown as on.
- Reconciliation offers only the action that the provider's sent check supports. No answer yet = neither.
- No timers at all. Time left on a ticket is "when loaded"; expiry is checked again on click.
- After a failed write the message says whether the change may still have been applied.
- Signed out, the browser console logs one 401 for the first read. That is expected; E2E should sign in first.

## For C5 (E2E)
- `npm run mock-api` starts a local test API on port 8000 and prints its test token. Then build with
  `NEXT_PUBLIC_CONTROL_API_URL=http://127.0.0.1:8000` and `npm start`.
- Sign in: `sign-in`, `sign-in-token`, `sign-in-submit`, `sign-in-error`, `sign-out`.
- Every page: `page`, `page-title`, `loaded-at`, `refresh-button`, `loading-state`, `error-state`, `stale-warning`,
  `action-notice`; header `site-header`, `nav-toggle` (phone), `nav-{overview,gates,reconciliation,approvals,channels,ops}`.
- `/`: `kill-switch-{card,state,engage,release,fallback,modal,reason}`, `neon-cu-{card,percent,level,gauge}`,
  `eac-{card,lag,status,quota}`, `watchdog-{card,state}`.
- `/gates`: `safety-lock-badge`, `gate-matrix`, `gate-{1..4}`, `rate-limits`, `check-CD-{01..10}`, `rollout`,
  `channel-{state,toggle}-<channel>`, `channel-modal`, `channel-reason`.
- `/reconciliation`: `job-<id>`, `check-<id>`, `confirm-<id>`, `abort-<id>`, `resolve-modal`, `resolve-reason`,
  `policy-table`, `ledger-table`.
- `/approvals`: `trigger-<NAME>`, `ticket-<id>`, `ttl-<id>`, `review-<id>`, `token-<id>`, `approve-<id>`, `abort-<id>`,
  `approval-modal`, `approval-reason`, `closed-tickets`.
- `/channels`: `channel-card-<account>`, `warmup-<account>`, `warmup-tiers`, `cooldown-tiers`, `plugin-files`,
  `adapter-<name>`, `onboarding-{open,modal,channel,account,owned,result}`.
- `/ops`: `backup-{AMB,BDB,HBC}`, `restore-drills`, `suppression-{total,version}`, `inbound-log`, `dev-ledger`, `kv-badge`.
- Dialog buttons are `<modal>-confirm` and `<modal>-cancel`; the typed word is `kill-switch-modal-phrase`.

## Verification (local, after a clean `npm ci`)
- `npx tsc --noEmit` 0, `npm run build` 0, `npm test` 85 passed, 0 failed, 0 skipped.
- `npm run scan` (also inside `npm test`): 30 files, 0 findings. It fails on banned colours, icons, animations, any
  timer, personal names and fake data in `src/`, and is itself tested against samples of each.
- Chrome at 1440x900 and 375x812, all six routes and sign-in: 0 horizontal overflow, 0 axe-core accessibility
  findings, 0 console errors apart from the signed-out 401.
- `python tools/check_pr_rules.py`: R1-R12 OK. The Python and EAC worker suites were not run; no file of theirs changed.
