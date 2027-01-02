# Audit P2: adversarial proof of the 4-gate shield, and live smoke

Branch `audit/p2-shield-proof-and-smoke`, stacked on AUDIT-1 (PR #3, `audit/p1-micro-system-audit`), which was
merged into this branch. PR #1, #2 and #3 stay open and are untouched. Variable names: the contract table in
`audit_p1_micro_system_report.md`. Nothing is deployed and nothing was sent.
Suite: `tests/shield_adversarial_proof/` (runs in the `python` CI job). Each regression was written and seen failing
before its fix; the failing versions are the first commit of this branch.

## Shield scorecard
| Gate | Attacks (test files) | Before | After |
|---|---|---|---|
| 4 Integrity | one flipped byte, missing or odd hashes, missing or lying checks, 31 code routes around the sender, 8 edits of locked files with a refreshed lock (`test_gate4_integrity.py`) | CRACKED | PASS |
| 1 Policy, tenants, quota | suppression, country, UK mailbox, provenance, swapped jobs, 32 workers under RLS, ceilings, compute budget (`test_gate1_*.py`) | CRACKED | PASS |
| 2 Authority, races, SSRF | EAC answers, KV poison, switch order, 32-worker races, fencing, 4 outbound clients (`test_gate2_*.py`) | CRACKED | PASS |
| 3 Post-flight | unknown outcomes, 1,000 bad logins, missed and hanging flush, 60 real process cycles (`test_gate3_postflight.py`) | CRACKED | PASS |
| Live smoke | sandbox mode only: no live variable was present (`test_live_smoke.py`, `tools/live_smoke.py`) | n/a | PASS (fail-closed proof); LIVE NOT RUN |

## Cracks found and fixed
| # | Crack | Fix |
|---|---|---|
| 1 | Kill switch turned ON between the pause question and the final transaction: the job was still sent (reproduced with 32 workers) | `upe.py` asks the switch again inside the final transaction, `FOR SHARE`, after the send queue |
| 2 | An older kill-switch OFF (slow push, or requeued from the dead-letter queue) undid a newer ON in the EAC | switch events carry a version; `outbox.py`, `eac.py` and the Worker ignore older ones; 4 new contract cases |
| 3 | A worker could authorize one job and dispatch a copy with another recipient, country or message | `mbc.unchanged`: the stored row is compared at authorize and in the final transaction |
| 4 | A job labelled US was sent to a lead recorded as DE, CA, AE or unknown | `JURISDICTION_MISMATCH`: the lead's country decides |
| 5 | A suppressed domain was never looked up | the lead's `email_domain_hmac` is checked against `global_suppression` |
| 6 | A UK free mailbox passed when the source called it corporate | intake records free mailboxes as `individual` |
| 7 | A lead without `source_url` / `source_url_ref` passed | `PROVENANCE_INCOMPLETE`; whitespace does not count |
| 8 | A contact reference ending in a newline was stored under a key no job matches, so the opt-out was lost | full match in `return_loop.py` and `hitl/models.py` |
| 9 | NaN / infinite budget, batch or interval read as NORMAL / PASS; NaN or negative counts passed SH-50 | every number is checked by type and range first |
| 10 | Backup client accepted https to metadata, private, loopback and credential URLs | same target rule as `ManagedHTTPClient` |
| 11 | CLI accepted https to private addresses, and a path such as `@other.host/` moved the token to another host | public https only, strict path; loopback / tailnet need `CONTROL_API_ALLOW_PRIVATE=1` |
| 12 | Header values with CR, LF or NUL reached the transport; the backup client's error text showed the value | `check_headers` before any send; the message never repeats a value |
| 13 | Reaper killed without saving state when the 270 s tick was missed; a hanging flush blocked every kill | late flush before the kill; flush runs in a thread with a 10 s limit |
| 14 | `check_pr_rules.py` missed `os.system`, `asyncio`, `ftplib`, `eval`, a split `"se" + "nd"`, replacing `shield.evaluate` at run time, and a shield verdict that is computed but ignored | R11 / R12 extended |

Also repaired: `test_forged_replayed_or_altered_allow_is_refused` took its times at collection, so it failed on a slow
machine (the base branch failed 1 of 6,934 here). It now takes them when the answer is made.
The first version of fix 1 held the switch row while senders queued, which delayed a switch-on. Repeated runs showed it;
the check moved behind the queue and the race test now also fails if the switch cannot overtake the queue.

## What held without a change
Flipped byte / missing hash; EAC wrong key, unknown kid, expiry, skew, tamper, unsigned, redirect, timeout, replay;
KV has no path into the sender; RLS and HITL isolation (0 rows, same answer for "foreign" and "unknown"); channel pause
race; fencing (31 stale workers, 1 send); 0 blind retries; lockout of A only; Neon 111.6 CU-h = HARD_BLOCK, 15.6 passes.

## Limits of this proof
- A send whose final transaction committed before the switch-on is already on its way and is not recalled.
- A static checker cannot see every dynamic trick. R12 covers the listed routes; review stays necessary.
- The SHA-256 lock covers `safety_guard.py`, `shield.py` and `upe.py`. Country rules, queue, EAC client and pause gate are
  protected by tests and R12, not by the lock.
- The lookup for suppressed domains works; no caller stores `InboundWebAdapter`'s `domain_suppression` yet. Whoever wires
  it must call `suppress(conn, domain_hmac, ...)`.
- DNS answers are not checked (no socket in `core_os`); a listed name that resolves to a private address relies on TLS.
- Plain `UPE` without a switch row sends; production must use `GuardedUPE` (`assert_guarded`), which blocks.

## Before cutover
1. Deploy the EAC Worker of this branch together with the client: an older Worker ignores the switch version.
2. Leads without `source_url` or `source_url_ref` are now refused. Fill it at intake.
3. Set `CONTROL_API_ALLOW_PRIVATE=1` where the CLI talks to loopback or the tailnet.
4. With the kill switch ON and the variables of `tools/live_smoke.py` set, run:
   - `python tools/live_smoke.py` (read-only; refuses to pass while the switch is off)
   - `python -m core_os.wiring.preflight_check`
   - `python -m core_os.dr_storage.dr_verifier --from drive`
   - `cd apps/eac-worker && npx wrangler deploy --dry-run`
   - `cd tests/e2e && npx playwright test --config playwright.live.config.ts`

## Fresh local run (0 failed / 0 skipped / 0 xfailed everywhere)
| Suite | Passed |
|---|---|
| `tests/shield_adversarial_proof` | 767 |
| full pytest with AUDIT-1 merged, Postgres 16, `max_connections=100` | 7812 |
| both leak gates, strict | 244 |
| EAC Worker vitest + tsc | 38 |
| live Worker round-trip | 16 / 16 |
| KV Worker vitest + tsc | 402 |
| dashboard vitest + tsc + design gate + build | 99 |
| Playwright 1440x900 + 375x812 | 94, live smoke 14 |
| `check_pr_rules.py` | R1-R12 OK |
