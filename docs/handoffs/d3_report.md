# D3 handoff: CORE-019, 7-trigger HITL approval and recovery gate

Branch `feat/d3-hitl-approval-gate`. Scope: human-in-the-loop governance only.
Paths touched: `core_os/hitl/`, `tests/hitl/`, this file. Nothing else in the repo changed.

## What it does
- A gated action that hits one of the 7 triggers stops and opens a review ticket. Nothing in
  `core_os/hitl/` sends anything outbound; approval only hands control back, and the caller still
  goes through UPE.
- Abort or expiry always releases the action's locks (account lease, prospect locks) through the
  callback passed to `HitlGate.open`.

## Modules (each under 150 lines)
| File | Contents |
|---|---|
| `triggers.py` | `HitlTrigger` enum: MANUAL_AUTH_RECONSENT, TWO_FACTOR_OWNER_VERIFY, COMPLIANCE_REVIEW_HOLD, UNKNOWN_SEND_RECONCILIATION, CONSENT_CONFLICT, ACCOUNT_OWNERSHIP_MISMATCH, REPEATED_SECURITY_FAILURES |
| `models.py` | frozen `HitlTicket`, `TicketState`, transition table (`OPEN -> IN_REVIEW -> APPROVED / ABORTED / EXPIRED_AUTO_ABORT`; OPEN may abort or expire directly), opaque-ref check (no addresses / PII) |
| `tokens.py` | `ReviewTokenIssuer`: 256-bit one-time token, 10 min TTL, only an HMAC-SHA256 digest bound to the ticket id is kept, `hmac.compare_digest` verify (dummy compare when nothing is pending), burned on redeem and on expiry |
| `bind.py` | `validate_review_bind`: literal IPv4 `127.0.0.1` or `100.64.0.0/10` only; `0.0.0.0`, `::`, public, LAN, link-local, IPv6 and hostnames raise `PublicBindForbiddenError` |
| `audit.py` | append-only SHA-256 hash-chained `AuditLog` of frozen `AuditEvent`s; `verify()` catches edits and gaps |
| `gate.py` | `HitlGate`: open / begin_review / approve / abort / sweep under one re-entrant lock |
| `errors.py` | HITL errors, all subclasses of `CoreOSError` |

## Behaviour notes
- 15 min hard TTL. `sweep()` auto-aborts every live ticket past its deadline, oldest first, revokes
  its token and runs the lock-release callback. A late approve / abort / begin_review also
  auto-aborts on the spot and raises `TicketExpiredError`.
- A release callback that raises is kept, audited as `LOCK_RELEASE_FAILED` and retried on every
  sweep until `LOCKS_RELEASED`. Each callback succeeds exactly once (also under concurrent sweeps).
- Idempotency: open with the same tenant + action_key while a ticket is live returns that ticket;
  approving an approved ticket or aborting an aborted one is a no-op (no new audit event, no
  second release).
- Approved tickets do not release locks: the resumed action keeps them and releases them itself.
- The token (10 min) can run out before the ticket (15 min); `begin_review` on an IN_REVIEW
  ticket issues a fresh token and kills the old one.
- State is in memory. Persisting tickets / audit to Neon is a later task (no migration in this PR).

## Tests
`python -m pytest tests/hitl -q` -> 131 passed, 0 failed, 0 skipped, 0 xfailed.
Full repo suite with local Postgres 16: 382 passed, 0 skipped. `tools/check_pr_rules.py` R1-R12 OK,
`tools/safety_lock.py` OK. CI not run (commits carry `[skip ci]` per the parallel-worker lock).

Covered: all 7 triggers through approve and abort, full state-transition table, single-use token
burn, 10 min boundary, foreign / wrong / reissued tokens, constant-time compare, plain token never
stored, bind allow-list and refusals, 15 min boundary, deterministic sweep order, guaranteed lock
release with retry, concurrent sweeps, duplicate-action idempotency, audit immutability and tamper
detection.

## Left for review
- PR left open, not merged. 
