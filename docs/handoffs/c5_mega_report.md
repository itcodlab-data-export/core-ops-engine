# C5-MEGA handoff: security regression and concurrency / budget pack

Owner: Core Ops. Branch `feat/c5-mega-security-load-contract-qa`, from `main` at d2da45d. PR left open, not merged.
Paths touched: `tests/security_chaos/`, `tests/load_bench/`, this file. No code was changed.

## Results (2026-12-31, local, PostgreSQL 16, fresh after the last edit)
| Run | Passed | Failed | Skipped / xfailed |
|---|---|---|---|
| `pytest tests/security_chaos/` | 309 | 0 | 0 |
| `pytest tests/load_bench/` | 24 | 0 | 0 |
| full `pytest` | 584 | 0 | 0 |

`tools/check_pr_rules.py` R1-R12 OK, `tools/safety_lock.py` OK, C3's hygiene scanner: no finding in these files. GitHub CI has
not run (`[skip ci]`). The pack adds about 75 s to the Python job, 50 s of it the 1,000-cycle run.

**13 of the 309 are `test_gap_*`: they pass because a weakness exists, not because it is covered.** Each one fails as
soon as the code is fixed and says to remove its `known_gap()` wrapper; from then on the contract is enforced.

## Weaknesses found in `main` (for the integrator; nothing was fixed here)
| # | Level | Where | What happens | Fix |
|---|---|---|---|---|
| 1 | High | `core_os/eac.py:149` `_post` | A 302 from the EAC address is followed. The bearer token is sent to the new host, and an ALLOW from that host is trusted | Opener that refuses redirects |
| 2 | Medium | `core_os/eac.py:135` | Any base URL is accepted: `http://`, private and metadata addresses | Require public https at construction |
| 3 | Medium | `core_os/secret_broker.py:230` | `RedactingFilter` cleans the message but not the traceback, so `log.exception()` can print a secret | Redact `exc_info` and `stack_info` too |
| 4 | Low | `core_os/shield.py:158` SH-12 | Field names `api-key`, `private-key`, `pwd`, `authorization` pass the credential check | Extend the pattern, then refresh the safety lock |
| 5 | Low | `core_os/inbound.py:84,93` | A list as type or source, or a non-ASCII signature, raises `TypeError` instead of `InboundRejected`. Nothing is written | Check types first |
| 6 | Low | `core_os/inbound.py:53` `suppress` | Any text is stored as `contact_hmac`, an address included | Use the reference rule of C2 / D3 |
| 7 | Low | `core_os/mbc.py:55` `enqueue` | No size limit: a 5 MB payload is stored | Cap the payload |
| 8 | Low | `core_os/upe.py:73` | The idempotency key covers the payload and `idempotency_keys` has no unique `job_id`. A sent job forced back to QUEUED with another payload is sent again. Needs direct database access | Unique index on `job_id` |

Also pinned: `secret_broker._REGISTRY` keeps every lease token for the life of the process (under 1 KB each).

Seen while trying the contracts on other branches (one-off runs):
- **D2, medium:** `ManagedHTTPClient.request` (`core_os/transport/client.py:49`) checks no target. It passed
  the cloud metadata address (link-local `169.254.169.254`, path `/latest/meta-data/`) with the Authorization header to its transport.
- **D3, medium:** `HitlGate.get / begin_review / approve / abort` take only a `ticket_id`, so a caller from tenant A can read
  or abort tenant B's ticket if it knows the id. C2 must check the tenant, or the gate must take it.
- C2 `Ref` and D3 `check_ref` pass the reference contract.

## Where the brief and `main` differ
- **No `tenant_id` on `main`.** Isolation is tested at its real boundary, branch + account: accounts, secrets, permits, sent checks.
- **Suppression is global on purpose.** An opt-out from one branch must stop all of them, so the test asserts exactly that.
- **No URL fetcher and no spreadsheet export on `main`.** The SSRF and formula checks are contracts with self-checks, ready to
  hook in. On `main` the tests prove that `eac.py` is the only module that can reach the network, and that formula, HTML
  and SQL text stays inert, bound data. It is stored as typed, so an export must escape it.

## Concurrency (16 workers, real PostgreSQL)
| Race | Result |
|---|---|
| 16 generations hold a real permit for one job and dispatch at once, 3 rounds | 1 send, 15 of 15 stale workers get `StaleWorkerError`, also on late writes |
| One permit used by 16 threads, 3 rounds | 1 send, 1 idempotency key, 15 refused |
| 16 jobs want one prospect, 3 rounds | 1 ALLOW, 15 `PROSPECT_LOCKED` |
| 16 workers claim one job, 5 rounds; 100 jobs | claimed once; no overlap |
| 8 reapers against the worker's own result write | 1 send, never re-queued |

## Budgets (1,000 cycles: 800 sent, 100 lost and settled by a sent check, 100 opted out)
| Measure | Value | Limit in the test |
|---|---|---|
| Python memory growth after warm-up (800 cycles) | 2.07 MB, mostly test doubles and one interpreter table | 4 MB |
| Held by `core_os` + `psycopg` | about 47 bytes per cycle | 128 bytes |
| Peak traced Python memory | 2.2 MB (not process RSS) | 161 MB, a tenth of 1.57 GB |
| Sessions open during a provider or EAC call | 0 | 0 |
| Session hold time | median 6.1 ms, p99 16.8 ms, on a local database | p99 under 1 s |
| Projected Neon compute, hourly runs | 15.6 CU hours a month (15.6 %) | under 75 |

The projection is a model: 0.25 CU, suspend after 5 idle minutes, 31 days, local database time. Neon was not used.
**Schedule warning:** one run every 10 minutes, day and night, comes to 111.6 CU hours, over the 100 of the free plan (assumes 60 s of
work per run). The same slices for 8 working hours a day, or a run every 30 minutes all day, come to 37.2 and stay NORMAL.

## Can these tests fail?
Defects were put into a copy of `core_os`, one at a time: claim without a row lock, prospect lock always taken, lock
mismatch ignored, signature not checked, account owner not checked, 4 KB leaked per claimed job, database session open
during a send, and both fencing checks removed. All eight were caught. Removing only the first fencing check changes
nothing visible, because the fenced write behind it still stops the stale worker.

## Files
`security_chaos/contracts.py` (reusable contracts and `known_gap`), `payloads.py`, three suites and a self-check;
`load_bench/harness.py` (metered sessions, thread start line, compute model) and two suites.
Hook-up at integration: `contracts.urls_are_guarded(guard)`, `redirects_do_not_leak(call, secret)`, `refs_are_opaque(validator)`,
`cells_are_inert(escape)`, `logs_hide(filter, secret)`, `tenants_are_isolated(store)`.
