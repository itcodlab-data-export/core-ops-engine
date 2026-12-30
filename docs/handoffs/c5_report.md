# C5 handoff: CORE-025, Playwright 6-route desktop / mobile E2E pack

Branch `feat/c5-playwright-e2e-pack` (PR #12, left open). Paths touched: `tests/e2e/`, this file.

## Status
- **The real C4 dashboard passes.** C4 `feat/c4-control-dashboard-ui` at 6d6c7a2, built with `npm run build` and served
  with `next start`, read-only from a temp folder.
- **Real C4 to real C2 round trip passes** (C2 `feat/c2-control-plane-api` at 3a07930). C2 has no production services yet,
  so its ports were C2's own in-memory test ports. Auth, routing, validation, contract and the SHA-256 lock were real;
  Neon and Cloudflare were not involved.
- GitHub CI has not run (`[skip ci]`), and no CI job runs this pack yet (`.github/workflows/` is outside C5 paths).

## Results (2026-12-31, local, fresh after the last edit)
| Run | Desktop 1440x900 | Mobile 375x812 | Failed | Skipped |
|---|---|---|---|---|
| `npm test` against the real C4 build, API mocked | 46 | 46 | 0 | 0 |
| `npm run test:live`, real C4 + real C2 | 7 | 7 | 0 | 0 |

- Of the 46 per size, 22 drive the dashboard (9 layout, 13 flows) and 24 check the fixtures and the audit itself.
- `npx tsc --noEmit`: 0 errors. `tools/check_pr_rules.py`: R1-R12 OK.
- All 6 routes at both sizes, plus the sign-in form and the unfolded gates with the menu open: 0 console errors,
  0 page errors, 0 failed responses, 0 horizontal overflow, 0 pulsing dots, 0 banned colours, icons or names. The one
  exception is the signed-out 401, which C4 documents and only the sign-in specs allow.
- The specs can fail: six defects were built into a copy of C4 one at a time (provider guard removed, RESUME word not
  needed, wide table on phone, pulsing dot with a banned colour, data kept after sign-out, owner authorization
  ignored). Each was caught.

## Findings for the integrator (nothing in C4 or C2 was changed)
1. **C2, low: a NUL character in `reason` is accepted.** `api/models/base.py:8`, `Reason`. PostgreSQL cannot store it, so
   once real ports are connected the write should fail as a 503 instead of a 422 (that last step is not tested).
   Repro: `POST /api/v1/control/kill-switch` with `{"engaged":true,"reason":"abc\u0000def"}` answers 200.
   Fix: refuse control characters.
2. **C4, low: the 16 KB body cap counts characters, after reading the whole body.** `apps/dashboard/src/lib/proxy.ts:69-70`.
   Repro: a signed-in POST with 16,000 two-byte letters (about 32 KB) is passed on to C2. Fix: check
   `Content-Length` first and count bytes.
3. **C4, gap: there is no gate filter.** The CORE-025 brief asks for one. `/gates` unfolds each gate's layers instead
   (`src/components/screens/gates.tsx`, `GateBlock`), and that is what the spec checks. Add a filter or drop it.
4. **C4 / C2, note:** the bridge drops query strings, so C2's `GET /reconciliation?limit=` cannot be used from the dashboard.

## Run
```
cd tests/e2e && npm ci && npx playwright install chromium
npm run typecheck
npm run test:contract                            # no dashboard needed
E2E_BASE_URL=http://127.0.0.1:3000 npm test      # built dashboard running; the API is mocked in the browser
npm run stack                                    # starts C2 (port 8000) and the built dashboard (port 3000)
npm run test:live                                # second terminal: nothing mocked in the browser
```
Build the dashboard with `NEXT_PUBLIC_CONTROL_API_URL=http://127.0.0.1:8000`. `npm run stack` needs a Python with
`requirements.txt`, `api/requirements.txt`; `E2E_API_DIR`, `E2E_DASHBOARD_DIR` and `E2E_PYTHON` point it elsewhere.

## Contents
| File | Job |
|---|---|
| `support/ui.ts` | routes and `data-testid`s: the one file to edit if C4 renames something |
| `support/page-audit.ts` | console, page-error, network, overflow, pulsing-dot and banned-design checks |
| `fixtures/control-api-contract.ts` | strict Zod contract, transcribed from C2's models |
| `fixtures/control-api-fixtures.ts` | stateful `page.route()` mock with session and fault injection; off-contract calls fail the test |
| `specs/layout-audit.spec.ts` | 6 routes, sign-in, unfolded gates, menu navigation |
| `specs/interactive-flows.spec.ts` | sign-in / out, kill switch, gates, channel pause, provider-match guard, confirm / abort, approvals, onboarding |
| `specs/api-contract-smoke.spec.ts`, `specs/audit-selfcheck.spec.ts` | fixtures against the contract; the audit catches each defect type |
| `live/live-smoke.spec.ts`, `live/serve_api.py` | 401 gate, cookie, round trips, roles, bridge refusals, C2 without services |
| `harness/server.mjs` | starts the real stack (it was a stand-in page before C4 existed) |

The mock equals C2's rules: a reason is required, CONFIRM needs provider check SENT, SAFE_ABORT needs NOT_SENT, no answer
allows neither, APPROVE needs the one-time token. The brief says 9 endpoints and lists 11; all 11 are covered.

## Tracker
CORE-025 row not touched, as instructed.
