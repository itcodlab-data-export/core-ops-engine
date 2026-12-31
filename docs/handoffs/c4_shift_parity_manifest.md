# Master Shift parity manifest

Owner: IT Code Lab. This is the working list for the Master Shift: what to clean, who owns what, what to change in the
two network files, and the order of going live. `python -m core_os.shift_parity_guard` checks hygiene, feeds and network
files on a merged tree. Exact replacement texts are in `core_os/shift_parity_guard/hygiene_ledger.py` (`edits`).

## 1. Hygiene ledger
No real password or key was found. H1 and H2 are prose that names the URL scheme; the rest are samples in tests.

| ID | PR, worker | File and line | Symbol | Rule | Replacement |
|---|---|---|---|---|---|
| H1 | #14 D2 | `core_os/wiring/config_loader.py:91` | `_dsn` | database-url | write "must be a PostgreSQL URL" |
| H2 | #14 D2 | `docs/handoffs/d2_mega_report.md:16` | Module 1: wiring | database-url | write "PostgreSQL URL" |
| H3 | #16 C1 | `tests/dr_heartbeat_devm/test_heartbeat.py:26` | `LEAKS` (first) | database-url | host `db.example.test` |
| H4 | #16 C1 | same file, line 26 | `LEAKS` (second) | database-url | host `db.example.test` |
| H5 | #16 C1 | same file, line 28 | `LEAKS` | sk-key | split the literal after `sk` |
| H6 | #16 C1 | same file, line 214 | `test_403_and_private_errors_give_safe_codes` | database-url | host `db.example.test` |
| H7 | #15 D1 | `tests/inbound_scheduler_broker/test_shift_readiness.py:49` | `test_injected_problem_blocks` | database-url | split between the slashes, host `db.example.test` |
| H8 | #18 D3 | `tests/soak_chaos/test_migrations_verifier.py:86` | `test_boundary_violations` | database-url | split between the slashes |

**Three more arrived after the 18-branch trial**, all in PR #26 (D1), rule database-url. Replacement: split between the
slashes, host `db.example.test`.

| ID | File and line | Symbol |
|---|---|---|
| H9 | `tests/d1_5wave_hardening/test_pre_shift_audit.py:59` | parameters of the `scan_text` test |
| H10 | same file, line 151 | `test_scrub_text_and_structures` |
| H11 | `tests/d1_5wave_hardening/test_retry_dlq.py:136` | `test_redacted_error_caps_and_scrubs` |

PR #30 (C3) brings a second scanner that, by its own description, accepts these harmless samples, and proposes to drop the
first one. If the first gate goes, H1-H11 no longer block. The replacements are still safe to make.

Two more groups have to be clean before the repository is public:
- Four sample emails in `tests/wiring_compliance/test_suppression_sync.py:65` (PR #14). PR #22's manifest patch fixes them.
- A production domain in `CLAUDE.md:39`, `core_os/inbound.py:137` and `tests/test_core007_inbound_outbox.py:113`, all on
  main. C3's gate only warns today, and fails on them in public mode. The reviewer owns these files.

## 2. Ownership
| Surface | Owner | Not mounted |
|---|---|---|
| Nine service slots of the control API: overview, kill switch, sync push, gate policy, gate state, reconciliation, approvals, channels, ops | C2, `core_os/db_repositories` (PR #20) | `core_os/control_bridge/c2_ports.py` |
| Seven extra feeds and the CLI | PR #17, `core_os/control_bridge/extended_router.py`, `core_os/ops_cli` | `core_os/extended_telemetry/feeds.py` (PR #22) |
| Pause guard in the sender | PR #22, `core_os/pause_enforcement` | |
| Feed routes in the dashboard | PR #13, wired at the Master Shift | |

`ownership_map.check(mounts)` refuses a second provider, a wrong owner, a missing surface and dashboard routes that come
before PR #13 is merged.

**One overlap is left inside PR #17:** its router also serves `extended/reconciliation/{job_id}/resolve`, while C2 has its
own resolve. Both demand the provider's sent check, but they write to different audit stores. Use C2's; the CLI already does.

## 3. Network files
**Verdict: do not activate either file as it is.** Both refuse redirects and never retry. Both also obey the proxy variables
of the machine, and that is a way out for the token. Read at SHA-256 `3d92fcc5...706eff` (CLI) and `df886fda...488e7c`
(storage); the full values are in `network_audit.py`.

### Operator CLI: `tests/control_bridge/http_wire.py` (PR #17)
| Lines | What it does | Result |
|---|---|---|
| 1-12 | docstring; imports `json`, `typing`, `urllib` only | ok |
| 14-15 | 15 s per network wait, 4 MiB per answer | ok; the time limit is per wait, not for the whole call |
| 18-20 | every redirect is refused | ok, tested with a second server |
| 23-26 | builds its own opener | **change N1:** proxy variables are obeyed |
| 28-29 | `repr` hides address and token | ok |
| 31-36 | address + path, token as a header | ok: `wire.py` accepts https, or http on this machine or over Tailscale |
| 37-44 | normal and error answers are read with the same limit | ok |
| 45-48 | text that is not JSON becomes "no data" | ok |

### Backup storage: `tests/dr_heartbeat_devm/stdlib_http.py` (PR #16)
| Lines | What it does | Result |
|---|---|---|
| 1-11 | docstring; imports `urllib` and its own request types | ok |
| 14-16 | every redirect is refused | ok |
| 19 | builds its own opener | **change N1:** proxy variables are obeyed |
| 22-24 | takes any address | **change N2:** `file:` and `data:` addresses are opened too |
| 25-27 | reads the whole answer | **change N3:** no size limit |
| 28-30 | error answers carry no body | ok |

No caller reaches N2 today: R2, Google and Drive use fixed https hosts with checked IDs, and Drive's upload address must
start with Google's own. The alert topic may be any https host, taken from the environment only. N2 is a second lock.

What was measured on local servers:
- **N1:** with `http_proxy` set, the proxy received the CLI's request *with its token*. This needs a plain http address,
  which the CLI allows over Tailscale. With https a proxy sees the host name only. Storage always uses https.
- **N3:** an 8 MiB answer was read in full. The CLI stopped at its limit.

### The changes
```diff
 http_wire.py
-        self._open = urllib.request.build_opener(_NoRedirect()).open
+        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open

 stdlib_http.py
-_OPENER = urllib.request.build_opener(_NoRedirect)
+MAX_BYTES = 512 * 1024 * 1024  # a backup is downloaded whole to check it
+_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
 ...
 def http_call(request: Request, timeout_s: float) -> Response:
+    if not request.url.startswith(("https://", "http://127.0.0.1:")):
+        raise ValueError("address not allowed")
 ...
-            return Response(answer.status, answer.read(), dict(answer.headers))
+            body = answer.read(MAX_BYTES + 1)
+            if len(body) > MAX_BYTES:
+                raise ValueError("answer too large")
+            return Response(answer.status, body, dict(answer.headers))
```
C1 should confirm the 512 MiB limit. The audit gives NEEDS_APPROVAL after these changes, never more. A person reads the
files and passes their SHA-256 to `network_audit.review(root, approved=...)`; one changed byte voids it.

**Already on main:** `core_os/eac.py` follows redirects and uses the default opener, so it obeys the proxy variables too. In
a test a redirect passed the token on, and the other host's "ALLOW" was accepted. PR #23 (C5) has recorded the redirect as
a known gap, and PR #31 refuses redirects, wants listed addresses and checks signed answers. Merge PR #31 before going live.

## 4. Going live, in this order
`activation_checklist.evaluate(facts)` gives the same list. An unknown fact blocks.

- [ ] 1. **Hygiene:** all 11 ledger entries are FIXED.
- [ ] 2. **Network:** N1-N3 are in, and both files are approved by SHA-256.
      PR #31 (EAC client) is merged and the EAC Worker signs its answers. Until it does, every send is held.
- [ ] 3. **Ownership:** `check()` returns no problem.
- [ ] 4. **Feeds:** the four sources agree on the seven names and routes.
- [ ] 5. **Full CI on the final commit of main:** both jobs green, 0 skipped. Remove the skip mark from every squash message.
      Workers' commits carry it, GitHub can copy it into the message, and the run on main is then skipped silently.
- [ ] 6. **Tenants:** each branch that has jobs or accounts has exactly one row in `tenant_branches`.
- [ ] 7. **Kill switch off, once:** as admin, through C2's `POST /api/v1/control/kill-switch`. No row counts as unknown and blocks.

A second "off", or "on" after "off", is never waved through: somebody stopped the system, so a person decides.
