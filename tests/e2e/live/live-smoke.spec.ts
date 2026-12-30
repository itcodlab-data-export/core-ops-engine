// Real dashboard server + real C2 app. Nothing is mocked in the browser. Start with `npm run stack`.
import { expect, test as base, type Page } from "@playwright/test";
import { FIXED_NOW } from "../fixtures/control-api-fixtures";
import { ENDPOINTS, PREFIX } from "../fixtures/control-api-contract";
import { PageAudit, horizontalOverflow } from "../support/page-audit";
import * as ui from "../support/ui";

// C2's own test tokens (tests/api/conftest.py).
const TOKEN = (role: string) => `test-${role}-${"x".repeat(32)}`;
const API = "http://127.0.0.1:8000";
const KEY = `ik_${"a".repeat(64)}`;

const test = base.extend<{ audit: PageAudit }>({
  audit: [async ({ page, request }, use) => {
    expect((await request.post(`${API}/test/reset`)).status()).toBe(200);
    await page.clock.setFixedTime(FIXED_NOW); // the clock of C2's test ports
    const audit = new PageAudit(page);
    audit.expected.push(/status of 401/, /^401 GET .*\/overview$/); // the one signed-out read
    await use(audit);
    expect([...audit.consoleErrors, ...audit.pageErrors, ...audit.networkFailures]).toEqual([]);
  }, { auto: true }],
});

async function open(page: Page, role = "admin") {
  await page.goto("/");
  await ui.signIn(page, TOKEN(role));
  await expect(page.getByTestId("kill-switch-card")).toBeVisible();
}

test("401 gate: without a session neither the API nor the dashboard gives data", async ({ page, request, audit }) => {
  audit.expected.push(/^401 POST .*\/session$/);
  for (const [name, e] of Object.entries(ENDPOINTS)) {
    const path = e.path.replace(/\{\w+\}/, "x");
    for (const base of [API, ""]) {
      const origin = new URL(page.url() === "about:blank" ? (process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000") : page.url()).origin;
      const res = await request.fetch(`${base || origin}${PREFIX}${path}`, { method: e.method, headers: { origin }, data: e.method === "POST" ? {} : undefined });
      expect(res.status(), `${name} via ${base || "dashboard"}`).toBe(401);
      expect(await res.json()).toMatchObject({ error: { code: "UNAUTHENTICATED" } });
    }
  }
  await page.goto("/");
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await ui.signIn(page, "wrong-token-".padEnd(44, "0"));
  await expect(page.getByTestId("sign-in-error")).toBeVisible();
  await expect(page.getByTestId("kill-switch-card")).toHaveCount(0);
});

test("sign-in: the token goes into a locked cookie that page scripts cannot read", async ({ page, context }) => {
  await open(page);
  const [cookie] = await context.cookies();
  expect(cookie).toMatchObject({ name: "control_session", httpOnly: true, sameSite: "Strict" });
  const seen = await page.evaluate(() => JSON.stringify([document.cookie, { ...localStorage }, { ...sessionStorage }, document.documentElement.outerHTML]));
  expect(seen).not.toContain(TOKEN("admin"));
});

test("all 6 routes load real C2 answers with 0 errors and 0 overflow", async ({ page }) => {
  await open(page);
  for (const r of ui.ROUTES) {
    await page.goto(r.path);
    await expect(page.getByTestId("loaded-at")).toContainText("Loaded");
    await expect(page.getByTestId("error-state")).toHaveCount(0);
    expect(await horizontalOverflow(page), r.path).toEqual([]);
  }
  await page.goto("/gates");
  await expect(page.getByTestId("safety-lock-badge"), "C2 read the real SHA-256 lock").toHaveText("SHA-256 match");
});

test("writes: all five kinds go dashboard -> C2 -> dashboard", async ({ page, request }) => {
  await open(page);
  await page.getByTestId("kill-switch-engage").click();
  await ui.confirmWithReason(page, "kill-switch-modal", "kill-switch-reason", "live stop");
  await expect(page.getByTestId("action-notice")).toContainText("Kill switch is on. EAC has the change.");

  await page.goto("/gates");
  await page.getByTestId("channel-toggle-mail").click();
  await ui.confirmWithReason(page, "channel-modal", "channel-reason", "live pause");
  await expect(page.getByTestId("channel-state-mail")).toHaveText("Paused");

  await page.goto("/reconciliation");
  await expect(page.getByTestId("abort-job-1"), "provider says sent").toBeDisabled();
  await page.getByTestId("confirm-job-1").click();
  await ui.confirmWithReason(page, "resolve-modal", "resolve-reason", "live settle");
  await expect(page.getByTestId("action-notice")).toContainText("job-1 is confirmed as sent");
  const again = await request.post(`${API}${PREFIX}/reconciliation/job-1/resolve`, {
    headers: { authorization: `Bearer ${TOKEN("admin")}` }, data: { action: "CONFIRM", idempotency_key: KEY },
  });
  expect(await again.json(), "C2 stored it").toMatchObject({ state: "CONFIRMED", replayed: true, audit: { reason: "live settle" } });

  await page.goto("/approvals");
  await page.getByTestId("review-hitl_1").click();
  await page.getByTestId("approve-hitl_1").click();
  await page.getByTestId("approval-modal-confirm").click();
  await expect(page.getByTestId("closed-hitl_1")).toContainText("Approved");

  await page.goto("/channels");
  await page.getByTestId("onboarding-open").click();
  await page.getByTestId("onboarding-channel").selectOption("mail");
  await page.getByTestId("onboarding-account").fill("acct-live-01");
  await page.getByTestId("onboarding-owned").check();
  await page.getByTestId("onboarding-modal-confirm").click();
  await expect(page.getByTestId("onboarding-result")).toContainText("acct-live-01");
});

test("roles: an auditor can read, but C2 refuses a write and the dashboard says so", async ({ page, audit }) => {
  audit.expected.push(/status of 403/, /^403 POST .*\/kill-switch$/);
  await open(page, "auditor");
  await page.getByTestId("kill-switch-engage").click();
  await page.getByTestId("kill-switch-reason").fill("live stop");
  await page.getByTestId("kill-switch-modal-confirm").click();
  await expect(page.getByTestId("kill-switch-modal-error")).toContainText("not allowed");
  await page.getByTestId("kill-switch-modal-cancel").click();
  await expect(page.getByTestId("kill-switch-card")).toHaveAttribute("data-state", "OFF");
});

test("the dashboard bridge refuses other origins and unknown paths", async ({ page, context }) => {
  await open(page);
  const base = new URL(page.url()).origin;
  const data = { engaged: true, reason: "forged" };
  const post = (headers: Record<string, string>, path = "/kill-switch") => context.request.post(`${base}${PREFIX}${path}`, { headers, data });
  expect((await post({ origin: "https://evil.example" })).status()).toBe(403);
  expect((await post({ origin: base }, "/not-a-route")).status()).toBe(404);
  expect((await post({ origin: base }, "/channels/..%2F..%2Fkill-switch/pause")).status()).toBe(404);
  expect((await context.request.get(`${base}${PREFIX}/healthz`)).status()).toBe(404);
  await page.getByTestId("refresh-button").click();
  await expect(page.getByTestId("kill-switch-card")).toHaveAttribute("data-state", "OFF");
});

test("today's C2 without services: every screen says so and shows no made-up value", async ({ page, request, audit }) => {
  audit.expected.push(/status of 503/, /^503 GET /);
  await request.post(`${API}/test/reset?bare=1`);
  await page.goto("/");
  await ui.signIn(page, TOKEN("admin"));
  for (const r of ui.ROUTES) {
    await page.goto(r.path);
    await expect(page.getByTestId("error-state"), r.path).toContainText("not connected yet");
    await expect(page.getByTestId("loaded-at")).toHaveText("Not loaded yet");
  }
});
