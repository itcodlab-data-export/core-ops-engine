# Master Shift P0 handoff: EAC lock, boundary guards, gate filter

Owner: IT Code Lab. Branch `feat/master-shift-p0-eac-c2-c4-hardening`, from `main` at d2da45d. PR left open, not merged.
The first commit imports files that are not on `main` yet, unchanged: C4 `apps/dashboard` (6d6c7a2), C2 `api/models/base.py`
(3a07930), C5 `tests/security_chaos` (dfaf529). The second commit holds the fixes, so review that one.

## Read first
1. **The EAC Worker must sign its answers before any remote EAC works.** The client now refuses unsigned answers, so every
   send HOLDs until then. Nothing is deployed yet, so nothing breaks today. `apps/eac-worker/` was outside the allowed
   paths; a tested patch is at the end of this file.
2. **2 of the 13 `test_gap_*` tests were flipped, not 13.** The other 11 need fixes in files outside the allowed paths, and
   the order was to flip only after the fix lands. They still pass because the weakness is still there.
3. **Merge after PR #11, #13 and #23.** With squash merges, git reports 8 add/add conflicts. Take this branch's version of
   all 8. That was tried: the result is what was tested below.

## Fixes
| Where | Before | Now |
|---|---|---|
| `core_os/eac.py` `_NoRedirect`, `_exchange` | A redirect got the bearer token, and its ALLOW was trusted | No redirect is followed, same host included |
| `core_os/eac.py` `_parse_base` | Any URL | https to a public host only. Private, metadata, loopback, IPv6, odd number formats, local names, credentials and queries are refused |
| `core_os/eac.py` `_post` | No allowlist, no proof of origin | Exact origin in `EAC_ALLOWED_ORIGINS`, and an HMAC-SHA256 signature over path, fresh nonce, request hash and raw answer |
| `core_os/eac.py` errors | Some network errors escaped as other types | Always `EACUnavailable`, no hidden exception chain; tokens and key are registered with the log filter; answers over 64 KB are refused |
| `api/models/base.py` `Reason` | NUL and control characters accepted | Refused with 422, also line separators and text-direction overrides. Hindi and joiners still pass |
| `apps/dashboard/src/lib/proxy.ts` `readBody` | Counted characters after reading the whole body; sign-in had no limit, even without a session | 16,384 bytes, counted while reading, on the bridge and on sign-in. Broken UTF-8 is 400 |
| `apps/dashboard` Gates | No filter | All / Enforced / Declined, kept in the address as `?layers=`. Existing `data-testid`s unchanged; new: `gate-filter`, `gate-filter-{all,enforced,declined,count}`, `layer-SH-nn` |

Notes
- **One loopback exception:** plain `http://127.0.0.1` still works without an allowlist, for a Worker on the same machine.
  `tests/test_core005_eac_contract.py` needs it and was outside the allowed paths. `localhost`, `::1` and https loopback are refused.
- **DNS:** gate R12 forbids `socket` in `core_os`, so a listed name that resolves to a private address is not looked up. It
  is still stopped by the TLS certificate check and the signature.
- **`/revalidate` and 403:** the dashboard has no such route. The bridge answers 404 and never forwards it (now tested);
  403 for foreign origins is unchanged and is checked before the body. The Worker itself answers 401 to a bad token.
- **New settings:** `EAC_ALLOWED_ORIGINS` and `EAC_ATTEST_KEY` (32+ characters, not one of the tokens). No existing key changes.
  C2-MEGA and D2-MEGA build the client with three arguments; both suites pass with it (409 and 535), and the settings come from the environment.

## Results (2026-12-31, local, fresh)
| Run | Passed | Failed | Skipped / xfailed |
|---|---|---|---|
| This branch: `pytest tests/security_chaos/` | 411 | 0 | 0 |
| This branch: full `pytest` | 662 | 0 | 0 |
| Integration*: `pytest tests/load_bench/` | 24 | 0 | 0 |
| Integration*: full `pytest` | 843 | 0 | 0 |
| Dashboard `vitest` / EAC Worker `vitest` | 97 / 31 | 0 | 0 |
| Playwright, real dashboard build, API mocked (46 desktop + 46 mobile) | 92 | 0 | 0 |
| Playwright live, dashboard + real C2 app (7 + 7) | 14 | 0 | 0 |

*Integration = a throwaway checkout of `main` + PR #11, #13, #12, #23 + this branch, because `main` has none of them yet.
`tsc`: 0 errors in the dashboard, the E2E pack and the Worker. `tools/check_pr_rules.py`: R1-R12 OK. The gate filter was also checked
once on the real build at both sizes (34 declined, 20 enforced, 54 all; reload keeps it; no overflow); PR #12 has no spec for it yet.
GitHub CI has not run (`[skip ci]`), and it has no job for the dashboard, the E2E pack or `api/`.

## Still open: 11 gap tests, 6 fixes outside the allowed paths
| Gap tests | File to change | Fix |
|---|---|---|
| 1, medium | `core_os/secret_broker.py` `RedactingFilter` | Redact tracebacks too |
| 4 | `core_os/shield.py` SH-12 | Add `api-key`, `private-key`, `pwd`, `authorization`; then refresh the safety lock |
| 3 | `core_os/inbound.py` `validate` | Check types before comparing |
| 1 | `core_os/inbound.py` `suppress` | Accept only opaque references |
| 1 | `core_os/mbc.py` `enqueue` | Cap the payload size |
| 1 | new migration | Unique `job_id` in `idempotency_keys` |

## Tracked for other owners
- **D2, medium, open:** `ManagedHTTPClient.request` (`core_os/transport/client.py:49`) still sends the Authorization header to any
  URL. It needs a per-account https allowlist. Hook-up test: `contracts.urls_are_guarded(guard)`.
- **D3, medium, open:** the in-memory `HitlGate` takes only a `ticket_id`. C2-MEGA's database version opens a tenant-scoped (RLS) session,
  so production should use that one. Hook-up test: `contracts.tenants_are_isolated(store)`.
- **Schedule:** a run every 10 minutes around the clock projects to 111.6 CU hours, over the free 100. Hourly runs project to 15.6.

## Patch for the EAC Worker (not applied)
Tried in a temp copy: `tsc` clean, its 31 tests pass, and the new Python client talked to it under `wrangler dev`: ALLOW and DENY
arrived signed, a wrong key was refused. Before deploying, set the secret `EAC_ATTEST_KEY` on the Worker and the same value in the CI secrets.
```diff
--- a/apps/eac-worker/src/index.ts
+++ b/apps/eac-worker/src/index.ts
@@ -15,6 +15,7 @@
   EAC: DurableObjectNamespace<ExecutionAuthCoordinator>;
   EAC_SYNC_TOKEN?: string;
   EAC_REVALIDATE_TOKEN?: string;
+  EAC_ATTEST_KEY?: string;
   MAX_LAG_MS?: string;
 }
 
@@ -103,6 +104,21 @@
   }
 }
 
+const hex = (b: ArrayBuffer): string => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
+
+/** 200 answers carry an HMAC over path, nonce, request hash and raw answer (checked in core_os/eac.py). */
+async function signed(env: Env, request: Request, path: string, sent: ArrayBuffer, body: unknown): Promise<Response> {
+  const res = json(200, body);
+  const key = env.EAC_ATTEST_KEY;
+  const nonce = request.headers.get("x-eac-nonce") ?? "";
+  if (!key || key.length < 32 || !/^[0-9a-f]{32}$/.test(nonce)) return res; // unsigned: a remote client refuses it
+  const enc = new TextEncoder();
+  const msg = ["eac-attest-v1", path, nonce, hex(await crypto.subtle.digest("SHA-256", sent)), JSON.stringify(body)].join("\n");
+  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
+  res.headers.set("x-eac-signature", hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg))));
+  return res;
+}
+
 const json = (status: number, body: unknown): Response =>
   new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
 
@@ -129,17 +145,18 @@
     const expected = route === "/sync" ? env.EAC_SYNC_TOKEN : env.EAC_REVALIDATE_TOKEN;
     if (!expected || expected.length < 16) return json(503, { error: "not_configured" });
     if (!authorized(request, expected)) return json(401, { error: "unauthorized" });
+    const sent = await request.arrayBuffer();
     let body: unknown;
     try {
-      body = await request.json();
+      body = JSON.parse(new TextDecoder().decode(sent));
     } catch {
       return json(400, { error: "bad_json" });
     }
     const stub = env.EAC.get(env.EAC.idFromName("global"));
     try {
-      if (route === "/sync") return json(200, await stub.sync(body));
+      if (route === "/sync") return signed(env, request, route, sent, await stub.sync(body));
       const lag = Number(env.MAX_LAG_MS ?? DEFAULT_MAX_LAG_MS);
-      return json(200, await stub.revalidate(body, Number.isFinite(lag) && lag > 0 ? lag : DEFAULT_MAX_LAG_MS));
+      return signed(env, request, route, sent, await stub.revalidate(body, Number.isFinite(lag) && lag > 0 ? lag : DEFAULT_MAX_LAG_MS));
     } catch {
       return json(route === "/sync" ? 400 : 500, { error: "rejected" });
     }
```
