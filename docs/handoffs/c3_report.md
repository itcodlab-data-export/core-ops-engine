# C3 handoff: KV read-only cache worker + public anti-leak gate

Branch `feat/c3-kv-cache-and-hygiene`. Not merged, nothing deployed, no secrets created.

## 1. apps/kv-cache-worker
- `GET` on `/cache/overview`, `/cache/gates`, `/cache/ops` only, read from KV keys `ui:overview`, `ui:gates`, `ui:ops`.
- Every response carries `X-Cache-Authority: READ_ONLY_NO_AUTH`. Hits: `Cache-Control: private, max-age=30`.
- Miss = 404 `cache_miss` + `X-Cache: MISS`; corrupt entry = miss; KV failure = 503. The UI must then ask the real API.
- Any method except GET = 405. Any `/revalidate`, `/permit`, `/suppression`, `/kill-switch`, `/sync` path = 403.
- Overlap decision: authority paths win over the method check, so `POST /revalidate` is 403, not 405.
- The binding type exposes only `get`, so a KV write from this worker does not compile.
- No login by design, so `workers_dev` and `preview_urls` are off. Reach it through a service binding.
- Before deploy: put the real KV namespace id in `wrangler.toml`. The writer of the three keys is not part of this
  PR; it must store a JSON object, set `expirationTtl`, and never store contacts.

## 2. tests/hygiene
- Scans every tracked file (binaries, symlinks, file names) for secrets, database URLs, private files, emails,
  production domains (stored as hashes), live deployment hosts and Google file IDs. Logs show a fingerprint, not the value.
- Local and reserved test hosts are allowed. Other exceptions are exact: file + rule + fingerprint.

### Open: 3 known leaks, blocking the public shift
The real domain is in files outside the C3 scope: `CLAUDE.md:39`, `core_os/inbound.py:137`,
`tests/test_core007_inbound_outbox.py:113`. Private CI passes with a warning. With `HYGIENE_PUBLIC_STRICT=1`
(set in the public template) the gate FAILS until their owners clean them.
The last two are one source name and must change together.

### Not covered by the gate
- Git history. Commit authors include a personal email, so the public repo should start from one fresh commit with a
  noreply author, not from a push of this history.
- Internal names in prose. `CLAUDE.md` and `STATE.md` list private repos and plans; review them by hand.

## 3. docs/ci-templates/public-ci.yml
- Top-level read-only permissions, cancel-in-progress, no secrets, actions pinned to commits.
- Jobs: hygiene (strict) first, then python, both workers, dashboard build + E2E.
- `apps/dashboard` is not on main yet. The job assumes `build` and `test:e2e` scripts and fails until it exists.
- The template was parsed and its locks are tested; it has not run on GitHub.

## Test results
- `apps/kv-cache-worker` vitest: 131 passed, 0 failed, 0 skipped. `tsc --noEmit` clean. Wrangler dry-run builds.
- `pytest tests/hygiene/ -q`: 53 passed, 0 failed, 0 skipped, 0 xfailed, 1 warning (the 3 known leaks).
- Full `pytest -q` on real Postgres: 304 passed. `tools/check_pr_rules.py`: OK.
- Strict mode today: 1 failed (the 3 known leaks), as intended.
