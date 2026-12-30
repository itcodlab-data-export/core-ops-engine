# C2 handoff: CORE-023 part B, control plane API

Branch `feat/c2-control-plane-api`. Paths touched: `api/`, `tests/api/`, this file. Not merged, nothing deployed.

## Before merging (integrator)
1. **Root `requirements.txt` needs the lines from `api/requirements.txt`** (`fastapi`, `pydantic`, `uvicorn`, `httpx`).
   Without them the `python` CI job stops at collection with `No module named 'fastapi'`. That file is outside C2 paths.
2. **No real services are plugged in.** With only this PR, every control endpoint answers `503 SERVICE_NOT_CONFIGURED`.
   Implement the ports in `api/ports.py` and pass them as `ControlServices(...)`.
3. **The C4 dashboard branch was not on GitHub when this was written**, so the 1:1 match is unchecked. The contract
   below is what C4 should compare against; `create_app().openapi()` gives the full schema.
4. GitHub CI has not run (`[skip ci]`).

## Run
`uvicorn api.control_plane:create_app --factory`. No CORS is set, so the dashboard should call it from its own server
side, which also keeps the token out of the browser.

| Env | Role | Notes |
|---|---|---|
| `CONTROL_API_TOKEN` | ADMIN | required; missing = 403 for everyone |
| `CONTROL_API_TOKEN_OPERATOR` | OPERATOR | optional; everything except the kill switch |
| `CONTROL_API_TOKEN_AUDITOR` | AUDITOR | optional; read only |

Tokens need 32+ characters and must differ, else the whole config is refused. The two extra variables are a C2
decision: one shared token cannot carry three roles unless the client is trusted to name its own.

## Contract (prefix `/api/v1/control`)
| Route | Roles | Request body | Response keys |
|---|---|---|---|
| `GET /overview` | all | | `kill_switch, neon, eac, gateway, channels, kv_cache, generated_at` |
| `POST /kill-switch` | ADMIN | `engaged: bool, reason` | `engaged, sync, audit` |
| `GET /gates` | all | | `gates, rate_limits, safety_guard, deliverability, rollout, channels` |
| `POST /channels/{channel}/pause` | ADMIN, OPERATOR | `action: PAUSE\|RESUME, reason` | `channel, paused, audit` |
| `GET /reconciliation?limit=1..200` | all | | `policy_decisions, execution_ledger, queue` |
| `POST /reconciliation/{job_id}/resolve` | ADMIN, OPERATOR | `action: CONFIRM\|SAFE_ABORT, idempotency_key, reason?` | `job_id, idempotency_key, state, replayed, audit` |
| `GET /approvals` | all | | `triggers, tickets` |
| `POST /approvals/{ticket_id}/action` | ADMIN, OPERATOR | `action: REQUEST_TOKEN\|APPROVE\|ABORT_RELEASE_LOCKS, review_token?, reason?` | `ticket_id, action, state, review_token, locks_released, audit` |
| `GET /channels` | all | | `channels, adapters, warmup_tiers, cooldown_tiers` |
| `POST /onboarding/start` (202) | ADMIN, OPERATOR | `channel, account_ref, owner_authorized: true, reason?` | `onboarding_id, channel, account_ref, status, audit` |
| `GET /ops` | all | | `backups, dev_ledger, suppression, a10_inbound` |
| `GET /healthz` (no prefix, public) | | | `status` |

Errors: `{"error": {"code", "fields"}}` with 401, 403, 404, 409, 410, 422 or 503. Input values are never echoed.

## Behaviour to know
- **Resolve does not overrule the provider.** CLAUDE.md says only a provider sent check resolves an unknown send, so
  CONFIRM needs `SENT` and SAFE_ABORT needs `NOT_SENT`. Anything else is 409 and nothing is written.
- `idempotency_key` is the job's own `ik_...` ledger key. The same request again returns the same result, `replayed: true`.
- Kill switch: if the EAC push fails, the state is already stored and the answer says `sync: PENDING_RETRY`.
- Unknown readings show the worst case: kill switch engaged, Neon HARD_STOP, EAC stale, CD check UNKNOWN.
- Gate layers, limits, warm-up and cooldown tiers and the SHA-256 status come live from `core_os/safety_guard.py`.
- An audit row that does not match the request is a 503, never a success.
- Onboarding connects an account its owner authorized. It creates no accounts.

## Plugging in the other branches
| Port | Source |
|---|---|
| `kill_switch`, `sync_push` | `core_os.outbox.set_kill_switch`, `outbox.run_once` (tested against real Postgres) |
| `overview.gateway` | D2 `GatewayBreaker.state` |
| `approvals` | D3 `HitlGate` (trigger and state names match) |
| `gate_state.deliverability` | D5 `run_all` (CD-01..CD-10) |
| `channels.adapters` | D5: mail, signal, analytics, media, A10 web |
| `ops.backups` | C1 `Stream` AMB / BDB / HBC and restore drills |

There is no table yet for control-plane audit rows, channel pause or onboarding; that needs a migration.

## Tests
`python -m pytest tests/api -q`: 157 passed. Full Python suite on PostgreSQL 16: 408 passed. 0 failed, 0 skipped,
0 xfailed (`tools/assert_clean_junit.py` clean). `tools/check_pr_rules.py`: R1-R12 OK. The EAC worker suite was not run;
nothing under `apps/` changed. The endpoint tests use in-memory ports that live only in `tests/api/`.

Combined with the D1, D2, D3, D5, C1 and C3 branches as pushed on 2026-12-31: no shared paths with C2, 867 passed,
1 failed. The failure is not in C2 files: the C3 hygiene gate flags six sample email addresses in D5's
`tests/adapters_deliverability/test_adapters_inbound_security.py` (lines 42-43). D5 or C3 has to settle it.
