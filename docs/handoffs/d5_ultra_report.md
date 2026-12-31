# D5-ULTRA handoff: human-review swap gate, X15 rehearsal, C3-safe fixture suite

- Branch: `feat/d5-ultra-deliverability-rehearsal` (from `origin/main`)
- Code commit: `3011dd0d2796bd5bb0d85ae9b54b4f4f56b35489`; this report is the next commit. All commits carry `[skip ci]`.
- Paths: `core_os/swap_approval_gate/`, `core_os/deliverability_rehearsal/`, `core_os/reconciliation_fixtures/`,
  `tests/ultra_d5_rehearsal/`, this file. PR #9, PR #19 and every other path untouched.

## Tests (fresh local run after the final commit)
- `tests/ultra_d5_rehearsal`: 217 passed, 0 failed, 0 skipped, 0 xfailed (offline, deterministic).
- Full `pytest -q`: 468 passed, 0 failed, 0 skipped, 0 xfailed.
- `tools/check_pr_rules.py`: R1-R12 OK.
- C3 `test_public_repo_hygiene.py` (read-only copy, run from /tmp): 0 violations. The suite also has its own
  C3-style scan (`test_hygiene_scan.py`) over every new file: emails only on reserved names, no secrets,
  no deploy hosts, no own domain or founder name, every file under 150 lines.

## Deliverables
| Wave | Module | What it does |
|---|---|---|
| 1 | swap_approval_gate/approval_queue.py | Deterministic standby-swap ticket (`PENDING_HUMAN_REVIEW`, `auto_swap: false`, no mailbox changes). Fails closed on missing region (US / IN / UK only), reason or domain. Approve needs a named reviewer, a listed same-region candidate and "root cause fixed"; result is `MANUAL_BY_OPERATOR`. Tickets expire after 72 h. |
| 1 | swap_approval_gate/audit_ledger.py | Append-only SHA-256 hash chain. Refs and codes are pattern-checked (no emails, URLs, free text); notes kept only as a digest; `verify()` catches any edit, drop or reorder. |
| 2 | deliverability_rehearsal/x15_simulator.py | Offline Sent-folder state machine: SENT (terminal), ABSENT after grace, timeouts / errors / odd answers stay REQUIRED + escalate, late arrival after ABSENT = conflict back to REQUIRED. |
| 2 | deliverability_rehearsal/dns_drift_matrix.py | Multi-domain drift matrix: SPF >= 10 lookups / PermError, DMARC missing / weak / regressed, Cloudflare orange-cloud mail records and ranges in SPF. Pauses only the affected domains. |
| 3 | reconciliation_fixtures/synthetic_factory.py | Seeded generator of reserved-name identities, message ids, `ik_` + 64-hex keys and job ids, all built at run time. |
| 3 | reconciliation_fixtures/parity_verifier.py | Checks the wire shapes line up: CORE-021 X15 inbound event, D5-MEGA verdict, control-plane resolve body (CONFIRM needs SENT, SAFE_ABORT needs NOT_SENT, unknown allows nothing). |

## Master Shift notes
- The parity verifier checks plain dict shapes, because CORE-021 (PR #9) and D5-MEGA (PR #19) are not on main yet.
  After both merge, a follow-up can feed their real objects through it.
- The swap gate never rotates domains or changes a live mailbox; an approved ticket is done by an operator by hand.
- The X15 simulator and drift matrix duplicate a small amount of D5-MEGA logic on purpose, so this branch has no
  dependency on the unmerged PRs.
