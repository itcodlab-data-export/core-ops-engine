# D5-MEGA handoff: provider reconciliation, CD-09 DNS drift monitor, cross-channel replay guard

- Branch: `feat/d5-mega-reconciliation-dns-replay` (from `origin/main`)
- Code commit: `aadfcf9dedd6bd34e61e0719a2c7f903dfcb09bc` (this report is the next commit). Every commit carries `[skip ci]`.
- Paths touched: `core_os/reconciliation/`, `core_os/dns_monitor/`, `core_os/replay_guard/`,
  `tests/reconciliation_dns_replay/`, this file. Nothing else.

## Tests (local, fresh run after the final code edit)
- `tests/reconciliation_dns_replay`: 54 passed, 0 failed, 0 skipped, 0 xfailed (offline, deterministic).
- Full `pytest -q`: 305 passed, 0 failed, 0 skipped, 0 xfailed (real local Postgres for the existing suite).
- `tools/check_pr_rules.py`: R1-R12 OK.
- C3 `tests/hygiene/test_public_repo_hygiene.py` (read-only copy, run outside this branch): 53 passed, 0 violations.
  Its only warning lists the three known pre-existing leaks in other workers' files (CLAUDE.md, inbound.py,
  test_core007); none come from this branch.

## Files added
| Path | What |
|---|---|
| reconciliation/verdict.py | Signed `ReconciliationVerdict` (HMAC), CONFIRM-needs-SENT / SAFE_ABORT-needs-NOT_SENT rule, `provider_check_port` for the control plane, inbound event builder |
| reconciliation/mail_reconciler.py | X15 Sent-folder proof via a read-only port: deterministic planned Message-ID + In-Reply-To / recipient HMAC / time-window cross-check |
| reconciliation/api_reconciler.py | Official-API outbox reconciliation (meta / x / linkedin official APIs) by client reference = idempotency key |
| dns_monitor/dns_snapshot.py | Mail-critical DNS snapshot: MX, SPF + lookup count, DKIM bits, DMARC policy, tracking CNAME, mail host A / CNAME |
| dns_monitor/drift_detector.py | Baseline vs current; critical findings emit a `DNS_DRIFT_CRITICAL` PAUSE for that domain's mailboxes only |
| dns_monitor/cloudflare.py | Cloudflare proxy range / CNAME detection for mail records |
| dns_monitor/blacklist_guard.py | Blocklist + spam-rate (< 0.10%) gate; quarantines only the degraded domain's mailboxes |
| replay_guard/cooldown_matrix.py | Region-scoped (US / IN / UK) cross-channel, same-company P1 -> P2 and 90-day exhausted cooldowns, fail closed |
| replay_guard/dedup_window.py | Canonical email (Gmail dots, +tags) + tenant-scoped HMAC fingerprint; blocks duplicate dispatches in a window |

## Behaviour summary
- Reconcilers never retry or send. Probe errors, timeouts, odd answers, duplicates or a Sent match that
  disagrees stay `RECONCILIATION_REQUIRED` with `escalate=True` (human approval gate).
- Once any verdict says SENT, the provider-check port keeps answering SENT, so a sent message is never aborted.
- DNS: SPF at 10+ lookups is a PermError block; DMARC missing, `p=none` or weakened is critical; Cloudflare
  proxying on MX / mail hosts or Cloudflare ranges in SPF is critical; a baseline older than 7 days is critical.

## Scope decisions
- Standby swap: the reputation gate only emits a `NEEDS_HUMAN_VERIFY` review request (`auto_swap: false`) listing
  clean same-region standby domains, with "fix the cause first" as its precondition. It never moves sending to
  another domain on its own, because rotating domains to get around a blocklist is not compliant.
- Dedup normalisation is used only to block duplicate sends to the same person; it adds no new contacts.
- `blacklist_guard` takes the 0.10% ceiling as a maximum; it can be tightened, never loosened. Cooldowns can only be lengthened.
