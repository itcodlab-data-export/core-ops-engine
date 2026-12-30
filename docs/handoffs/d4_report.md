# D4 handoff - CORE-020 + CORE-022

Worker: D4. Branch: `feat/d4-channels-cluster-onboarding`. PR left open (not merged), commits carry `[skip ci]`.
Scope: clean, compliant only. Official OAuth / Admin APIs and declarative channel configs. No anti-detection,
account-farm, proxy, fingerprint, CAPTCHA or unsolicited-DM logic; those words freeze a channel on sight.

## CORE-020 Part A - 3-YAML channel loader
- `channels/{email, meta_official_api, x_official_api, linkedin_official_api, _plugin_template}/`
  each with `policy.yaml`, `connector.yaml`, `onboarding.yaml` (synthetic placeholders, env var names only).
- `core_os/cluster/yaml_lite.py`: strict YAML subset, no new dependency (pyproject untouched).
- `core_os/cluster/channel_schema.py`: per-file schema, allow-lists, limits <= pinned `safety_guard.CEILINGS`,
  lane / pipeline cross-checks, forbidden-capability scan.
- `core_os/cluster/channel_loader.py`: `load_all()` -> `ChannelRegistry`; a bad channel is frozen with a sanitized
  reason (file:key: rule, never values), the rest load. `require()` raises `ChannelContractFrozenError`
  (frozen / unknown) or `ChannelDisabledError`. `freeze()` for run-time contract mismatch.
- Shipped state: `email` active; three social channels disabled; template never active.

## CORE-020 Part B - core cluster
- M `core_rules.py`: global rules + channel limits; a limit above the pinned ceiling freezes the channel.
- WB `worker_brain.py`: priority queue, handler registry, kind / channel / action checks at submit AND at run
  time (frozen later = HELD), handler error = FAILED once, no blind retry, no outbound call (UPE stays the
  only chokepoint).
- RM `research_manager.py`: `ResearchIntake` protocol + manager; refuses PII in topics, unknown source kinds,
  inactive channels and duplicates; hands accepted requests to WB.
- DEV M `dev_memory.py`: writes `dev_memory_events` (existing table, no migration), validates kind / status /
  ref / SHA, scrubs secret-looking keys and strings, 8 KB cap.

## CORE-022 - authorized account onboarding
- `core_os/onboarding/pipeline.py`: `INIT -> DNS_DELIVERABILITY_CHECK -> HITL_OAUTH_APPROVAL ->
  SECRET_BROKER_VAULT -> WARMUP_14D_ENROLLED`, anything else -> `REJECTED_FAIL_CLOSED` (terminal).
  Social channels use `INIT -> HITL_OAUTH_APPROVAL -> SECRET_BROKER_VAULT`.
- Begin: owner-authorized flag, provider allowed by connector.yaml, mail lane = Google Workspace / Zoho Admin.
- DNS (`dns_check.py`, injected probe, no network code): ownership TXT, one SPF ending -all/~all (+provider
  include), MX, DKIM key, DMARC policy; isolation = not the primary domain or its parent, one workspace per domain.
- HITL: approved human record + ticket, grant provider and scopes inside connector.yaml; tokens / TOTP seed
  sealed at once by `core_os.secret_broker.SecretBroker`, only envelopes kept; secret fields are `repr=False`.
- Warm-up (`warmup.py`): 14-day ramp taken from the shield's pinned `WARMUP_RAMP` (0,0,2x5,5x7 per day),
  then the pinned mail_daily ceiling. Ordinary volume ramp for the owner's own verified domain.

## Tests
`tests/channels_onboarding/` (7 files): 140 passed, 0 failed, 0 skipped, 0 xfailed.
Full suite with real Postgres 16: 391 passed (251 existing + 140 new). `tools/check_pr_rules.py`: R1-R12 OK.
CI is skipped by `[skip ci]`; run locally: `python -m pytest -q` and `python tools/check_pr_rules.py`.

## Not done here (other owners / later)
- STATE.md / CHANGELOG.md entries (locked for workers; the merging session adds them).
- Writing `warmup_started_at` into `account_shield_state` after enrolment (needs a small DB step; the shield
  already enforces the same ramp from that column).
- A real DNS probe and real OAuth consent adapters (provider adapters arrive through UPE in a later PR).
