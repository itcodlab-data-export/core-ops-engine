// Needs no dashboard, server or network.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { ENDPOINTS, PREFIX, cuTier, type EndpointName } from "../fixtures/control-api-contract";
import { ControlApiMock, REVIEW_TOKEN, handle, initialState, isDataRequest, matchEndpoint } from "../fixtures/control-api-fixtures";

const repo = (p: string) => readFileSync(fileURLToPath(new URL(`../../../${p}`, import.meta.url)), "utf8");
const KEY_A = `ik_${"a".repeat(64)}`;
const KEY_B = `ik_${"b".repeat(64)}`;

// One valid request per endpoint.
const SAMPLES: Record<EndpointName, { url: string; body?: unknown }> = {
  overview: { url: "/overview" },
  killSwitch: { url: "/kill-switch", body: { engaged: true, reason: "drill" } },
  gates: { url: "/gates" },
  channelPause: { url: "/channels/mail/pause", body: { action: "PAUSE", reason: "drill" } },
  reconciliation: { url: "/reconciliation" },
  reconciliationResolve: { url: "/reconciliation/job-recon-001/resolve", body: { action: "CONFIRM", idempotency_key: KEY_A } },
  approvals: { url: "/approvals" },
  approvalAction: { url: "/approvals/hitl_001/action", body: { action: "REQUEST_TOKEN" } },
  channels: { url: "/channels" },
  onboardingStart: { url: "/onboarding/start", body: { channel: "mail", account_ref: "acct-1", owner_authorized: true } },
  ops: { url: "/ops" },
};
const NAMES = Object.keys(ENDPOINTS) as EndpointName[];

for (const name of NAMES) {
  test(`fixture for ${ENDPOINTS[name].method} ${ENDPOINTS[name].path} follows the contract`, () => {
    const { url, body } = SAMPLES[name];
    const spec = ENDPOINTS[name];
    for (const prefix of ["", "/api/control", PREFIX]) {
      expect(matchEndpoint(spec.method, prefix + url)).toMatchObject({ kind: "endpoint", name });
    }
    const m = matchEndpoint(spec.method, url);
    const params = m.kind === "endpoint" ? m.params : {};
    expect(spec.request.safeParse(body).success).toBe(true);
    const reply = handle(initialState(), name, params, body);
    expect(reply.status).toBe(spec.ok);
    spec.response.parse(reply.body);
    // Strict: one extra key must fail.
    expect(spec.response.safeParse({ ...(reply.body as object), extra: 1 }).success).toBe(false);
  });
}

test("the contract covers exactly the paths in the CORE-025 brief", () => {
  expect(NAMES.map((n) => ENDPOINTS[n].path)).toEqual(["/overview", "/kill-switch", "/gates",
    "/channels/{channel}/pause", "/reconciliation", "/reconciliation/{job_id}/resolve", "/approvals",
    "/approvals/{ticket_id}/action", "/channels", "/onboarding/start", "/ops"]);
});

test("invalid requests are refused", () => {
  const onboard = { channel: "mail", account_ref: "acct-1", owner_authorized: true };
  const bad: [EndpointName, unknown][] = [
    ["killSwitch", { engaged: true }], ["killSwitch", { engaged: "yes", reason: "drill" }], ["killSwitch", { engaged: true, reason: " x " }],
    ["channelPause", undefined], ["channelPause", { action: "STOP", reason: "drill" }],
    ["reconciliationResolve", { action: "RETRY", idempotency_key: KEY_A }], ["reconciliationResolve", { action: "CONFIRM", idempotency_key: "ik_1" }],
    ["approvalAction", { action: "APPROVE" }], ["approvalAction", { action: "REQUEST_TOKEN", review_token: REVIEW_TOKEN }],
    ["onboardingStart", { ...onboard, owner_authorized: false }], ["onboardingStart", { ...onboard, account_ref: "someone@example.com" }],
    ["onboardingStart", { ...onboard, extra: 1 }],
  ];
  for (const [name, body] of bad) expect(ENDPOINTS[name].request.safeParse(body).success, `${name}`).toBe(false);
  expect(matchEndpoint("GET", "/api/kill-switch").kind).toBe("wrong-method");
  expect(matchEndpoint("GET", "/api/unknown").kind).toBe("none");
});

test("reconciliation: the provider check decides, a repeat is a replay", () => {
  const s = initialState();
  const act = (n: 1 | 2 | 3, action: string, key: string) => {
    const r = handle(s, "reconciliationResolve", { job_id: `job-recon-00${n}` }, { action, idempotency_key: key });
    return [r.status, (r.body as { replayed?: boolean }).replayed];
  };
  expect(act(1, "SAFE_ABORT", KEY_A)).toEqual([409, undefined]); // provider says SENT
  expect(act(2, "CONFIRM", KEY_B)).toEqual([409, undefined]); // provider says NOT_SENT
  expect(act(1, "CONFIRM", KEY_B)).toEqual([409, undefined]); // wrong key
  expect(act(3, "CONFIRM", `ik_${"c".repeat(64)}`)).toEqual([409, undefined]); // no provider answer yet
  expect(s.queue).toHaveLength(3);
  expect(act(1, "CONFIRM", KEY_A)).toEqual([200, false]);
  expect(act(1, "CONFIRM", KEY_A)).toEqual([200, true]);
  expect(act(1, "SAFE_ABORT", KEY_A)).toEqual([409, undefined]);
  expect(act(2, "SAFE_ABORT", KEY_B)).toEqual([200, false]);
  expect(s.queue.map((j) => j.job_id)).toEqual(["job-recon-003"]);
});

test("approvals: no approval before review, with a wrong token, or after closing", () => {
  const s = initialState();
  const act = (action: string, review_token?: string) => {
    const r = handle(s, "approvalAction", { ticket_id: "hitl_001" }, { action, review_token });
    if (r.status === 200) ENDPOINTS.approvalAction.response.parse(r.body);
    return r.status;
  };
  expect([act("APPROVE", REVIEW_TOKEN), act("REQUEST_TOKEN"), act("APPROVE", "wrong-token-0000000"), act("APPROVE", REVIEW_TOKEN),
    act("ABORT_RELEASE_LOCKS")]).toEqual([409, 200, 403, 200, 409]);
  expect(handle(s, "approvalAction", { ticket_id: "hitl_002" }, { action: "ABORT_RELEASE_LOCKS" }).status).toBe(200);
  expect(handle(s, "channelPause", { channel: "fax" }, { action: "PAUSE", reason: "drill" }).status).toBe(404);
});

test("fixtures agree with core_os: gate registry, ceilings, CU guard, EAC lag", () => {
  const source = repo("core_os/safety_guard.py");
  const rows = [...source.matchAll(/^ {4}\((\d+), (\d), _([PD]), "([^"]+)"\),$/gm)].map((m) => ({
    layer_id: `SH-${m[1]!.padStart(2, "0")}`, gate: Number(m[2]), status: m[3] === "P" ? "PROTECTIVE" : "DECLINED", name: m[4],
  }));
  expect(rows).toHaveLength(54);
  const body = ENDPOINTS.gates.response.parse(handle(initialState(), "gates", {}, undefined).body);
  const shown = body.gates.flatMap((g) => g.layers.map((l) => ({ ...l, gate: g.gate })));
  expect(shown.sort((a, b) => a.layer_id.localeCompare(b.layer_id))).toEqual(rows);

  const ceilings = source.slice(source.indexOf("CEILINGS: Mapping"), source.indexOf("WARMUP_RAMP ="));
  expect(body.rate_limits).toEqual(Object.fromEntries([...ceilings.matchAll(/"(\w+)": (\d+)/g)].map((m) => [m[1], Number(m[2])])));

  const cu = repo("core_os/cu_guard.py");
  const at = (n: string) => Number(cu.match(new RegExp(`^${n} = ([\\d.]+)`, "m"))![1]);
  for (const [name, tier, below] of [["THROTTLE_AT", "THROTTLE", "NORMAL"], ["SOFT_STOP_AT", "SOFT_STOP", "THROTTLE"],
    ["HARD_STOP_AT", "HARD_STOP", "SOFT_STOP"]] as const) {
    expect([cuTier(at(name)), cuTier(at(name) - 0.001)]).toEqual([tier, below]);
  }
  const eac = ENDPOINTS.overview.response.parse(handle(initialState(), "overview", {}, undefined).body).eac;
  expect(repo("core_os/eac.py").replaceAll("_", "")).toContain(`DEFAULTMAXLAGMS = ${eac.max_lag_ms}`);
});

test("fixtures hold no e-mail address or phone number", () => {
  const text = JSON.stringify(NAMES.map((n) => {
    const m = matchEndpoint(ENDPOINTS[n].method, SAMPLES[n].url);
    return handle(initialState(), n, m.kind === "endpoint" ? m.params : {}, SAMPLES[n].body).body;
  }));
  expect(text).not.toMatch(/[\w.+-]+@[\w-]+\.\w+/);
  expect(text.replace(/"0{64}"/g, "")).not.toMatch(/\+?\d{10,}/);
});

test("page navigations and Next.js payload requests are not treated as API calls", () => {
  const r = (type: string, url = "http://x.test/gates", headers = {}) =>
    isDataRequest({ resourceType: () => type, url: () => url, headers: () => headers });
  expect([r("document"), r("fetch"), r("xhr"), r("fetch", "http://x.test/gates?_rsc=1"), r("fetch", undefined, { rsc: "1" })])
    .toEqual([false, true, true, false, false]);
});

test("the interceptor answers every endpoint in a real page, on any origin", async ({ page }) => {
  await page.route("http://app.test/", (r) => r.fulfill({ contentType: "text/html", body: "<h1>blank</h1>" }));
  await page.goto("http://app.test/");
  const api = new ControlApiMock("http://app.test");
  await api.install(page);
  const requests = NAMES.map((n) => ({ method: ENDPOINTS[n].method, ...SAMPLES[n] }));
  const statuses = await page.evaluate(async (reqs) => {
    const out: number[] = [];
    for (const base of ["/api/v1/control", "https://api.example.test/api/v1/control"]) {
      for (const r of base.startsWith("/") ? reqs : reqs.filter((x) => x.method === "GET")) {
        const init = { method: r.method, headers: { "content-type": "application/json" }, body: r.body ? JSON.stringify(r.body) : undefined };
        out.push((await fetch(base + r.url, init)).status);
      }
    }
    return out;
  }, requests);
  expect(statuses).toEqual([...NAMES.map((n) => ENDPOINTS[n].ok), ...NAMES.filter((n) => ENDPOINTS[n].method === "GET").map(() => 200)]);
  expect(new Set(api.calls.map((c) => c.name))).toEqual(new Set(NAMES));
  expect(api.problems).toEqual([]);

  // Off-contract calls never leave the machine and are reported.
  const off = await page.evaluate(async () => [
    (await fetch("/api/unknown")).status,
    (await fetch("/api/kill-switch", { method: "POST", body: "{}" })).status,
  ]);
  expect(off).toEqual([501, 501]);
  expect(api.problems).toHaveLength(2);
});
