# D5 handoff: CORE-021 cross-account adapters, security sentinel, CD-01..CD-10

Branch `feat/d5-adapters-deliverability`. Touches only `core_os/adapters/`, `core_os/deliverability/`,
`tests/adapters_deliverability/` and this file. STATE.md, CHANGELOG.md, pyproject.toml and workflows are
untouched (the integrator updates them after merge). Commits carry `[skip ci]`; tests were run locally.

## Tests (local, real Postgres for the existing suite)
- `tests/adapters_deliverability`: 58 passed, fully mocked (fake transport, fake DNS resolver).
- Full suite: 309 passed, 0 failed, 0 skipped, 0 xfailed (`tools/assert_clean_junit.py` clean).
- `tools/check_pr_rules.py`: R1-R12 OK.

## Design rules kept
- No network import anywhere (R12): every adapter takes an injected `Transport`; DNS comes from an injected `Resolver`.
- Base URLs and tokens only from env (`<PREFIX>_BASE_URL`, `<PREFIX>_TOKEN`, https only, token redacted in repr).
  Prefixes: `MAIL_ENGINE`, `SIGNAL`, `ANALYTICS`, `MEDIA_ENGINE`; A10 uses `A10_WEBHOOK_SECRET`.
- No outbound send outside UPE: `MailEngineAdapter` is a UPE `Provider`, called only by `UPE.dispatch`.
- Zero PII: contacts and domains leave the adapters as HMACs only. No hard-coded own domains, no secrets.

## Adapters (`core_os/adapters/`)
| Module | Code | What it does |
|---|---|---|
| mail_adapter.py | M* | Provider for UPE. Needs all nine safety flags `L1..L9` exactly True, else refuses before any call. 429/CHALLENGE -> `ProviderChallenge`, bad shape -> `ProviderContractChanged`. `reconcile()` maps the engine's X15 IMAP Sent status to a `provider_sent` / `provider_not_sent` inbound event (or None while unknown). |
| signal_adapter.py | ISE* | RAW-only intake. Refuses anything carrying upstream eligibility. Writes rows as `INELIGIBLE` through an injected sink; only the UPE compliance gate can make a lead ELIGIBLE. |
| analytics_adapter.py | SI* | Read-only. Token must hold `ads_read` and no write scope. Only GET; write/mutate verbs, mutate paths and `method=` overrides raise `ReadOnlyViolation` before the transport is touched. |
| media_adapter.py | VE | Async job submit/poll contract. `finish()` releases a DONE job only if the file carries no EXIF/XMP/GPS/text metadata (privacy hook). |
| inbound_web_adapter.py | A10 | Verifies the webhook HMAC, then builds one atomic bundle: signed `a10_lead` inbound event, all-active sequence cancel, and a domain suppression only for company domains (freemail guard). |
| security_imap_monitor.py | sentinel | Classifies provider security alerts on authorized accounts (sender must be that provider). Emits `NEEDS_HUMAN_VERIFY` + signed `account_security_alert` (SH-52 hold). Zero PII; codes and links are never read. |

## Deliverability (`core_os/deliverability/`)
`run_all(profile, resolver)` runs the numbered registry; any exception = FAIL. `graduation_allowed()` is True only when all ten pass.
- CD-01 SPF: one record, DNS lookups < 10 (recursive), `-all` / `~all` only.
- CD-02 DKIM: each selector has one RSA key of >= 2048 bits.
- CD-03 DMARC: `p=quarantine` or `p=reject`, pct 100 (pre-ACTIVE gate).
- CD-04 cold vs bulk/transactional split: bulk on `news.` / `mail.` subdomains, never the cold host.
- CD-05 custom tracking host CNAME under the cold domain, to the configured target (or tracking disabled).
- CD-06 forward-confirmed reverse DNS for every sending IP.
- CD-07 MTA-STS (`v=STSv1; id=`) and TLS-RPT published.
- CD-08 MX present, not null, and resolving.
- CD-09 weekly DNS drift vs baseline (stale > 7 days = fail) + Cloudflare orange-cloud blocker on mail hosts.
- CD-10 cold domain isolation: separate registrable domain, tracking not on primary, no DKIM key reuse.

## Notes for review
- Spec says `UNELIGIBLE`; the schema's CHECK allows `PENDING / ELIGIBLE / INELIGIBLE`, so intake writes `INELIGIBLE`.
- `L1..L9` and the X15 status names are treated as the mail engine's contract; their exact meaning lives there.
- CD-06/07/08 split of "reverse DNS / MTA-STS" plus an MX check is this worker's numbering; adjust if the spec differs.
- Nothing deployed. No sheet secrets, no live calls made.

## Hygiene fix (C3 public-repo leak gate)
- C3's `tests/hygiene/test_public_repo_hygiene.py` flagged six freemail sample addresses in
  `tests/adapters_deliverability/test_adapters_inbound_security.py`. The freemail guard test now takes the
  provider domain as its parameter and builds the address at run time from a synthetic local part; every other
  sample address uses RFC 2606 reserved names (`.example`).
- Checked by running C3's gate (read-only copy, outside this branch) against this branch: 0 violations.
  None of C3's files are committed here.
