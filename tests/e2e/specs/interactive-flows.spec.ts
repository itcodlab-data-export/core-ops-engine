import { CONTROL_TOKEN, REVIEW_TOKEN, fail } from "../fixtures/control-api-fixtures";
import { horizontalOverflow } from "../support/page-audit";
import { expect, test } from "../support/test";
import * as ui from "../support/ui";

const bodies = (calls: { body: unknown }[]) => calls.map((c) => c.body);

test("sign-in: a wrong token is refused, the right one opens the page, sign-out closes it", async ({ page, api, audit }) => {
  api.signedIn = false;
  audit.expected.push(/status of 401/, /^401 (GET .*\/overview|POST .*\/session)$/);
  await page.goto("/");
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await expect(page.getByTestId("kill-switch-card"), "no data before sign-in").toHaveCount(0);
  await expect(page.getByTestId("sign-in-submit")).toBeDisabled();

  await ui.signIn(page, "wrong-token-".padEnd(40, "0"));
  await expect(page.getByTestId("sign-in-error")).toBeVisible();
  await expect(page.getByTestId("kill-switch-card")).toHaveCount(0);

  await ui.signIn(page, CONTROL_TOKEN);
  await expect(page.getByTestId("kill-switch-card")).toBeVisible();
  await expect(page.getByTestId("sign-in")).toHaveCount(0);

  await page.getByTestId("sign-out").click();
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await expect(page.getByTestId("kill-switch-card"), "data is gone after sign-out").toHaveCount(0);
});

test("kill switch: cancel sends nothing, stop needs a reason, resume also needs RESUME typed", async ({ page, api }) => {
  await page.goto("/");
  const m = ui.modal(page, "kill-switch-modal");
  await page.getByTestId("kill-switch-engage").click();
  await expect(m.box).toBeVisible();
  expect(await horizontalOverflow(page), "dialog fits the screen").toEqual([]);
  await m.cancel.click();
  await expect(m.box).toHaveCount(0);
  await page.getByTestId("kill-switch-engage").click();
  await page.keyboard.press("Escape");
  await expect(m.box).toHaveCount(0);
  expect(api.callsTo("killSwitch"), "cancel and Escape send nothing").toEqual([]);

  await page.getByTestId("kill-switch-engage").click();
  await ui.confirmWithReason(page, "kill-switch-modal", "kill-switch-reason", "e2e stop");
  await expect(page.getByTestId("kill-switch-card")).toHaveAttribute("data-state", "ON");
  await expect(page.getByTestId("action-notice")).toContainText("Kill switch is on");

  await page.getByTestId("kill-switch-release").click();
  await page.getByTestId("kill-switch-reason").fill("e2e resume");
  await expect(m.confirm, "locked until RESUME is typed").toBeDisabled();
  await page.getByTestId("kill-switch-modal-phrase").fill("resume");
  await expect(m.confirm, "the word is case-sensitive").toBeDisabled();
  await page.getByTestId("kill-switch-modal-phrase").fill("RESUME");
  await m.confirm.click();
  await expect(page.getByTestId("kill-switch-card")).toHaveAttribute("data-state", "OFF");
  expect(bodies(api.callsTo("killSwitch"))).toEqual([{ engaged: true, reason: "e2e stop" }, { engaged: false, reason: "e2e resume" }]);
});

test("kill switch: a double click sends one request", async ({ page, api }) => {
  await page.goto("/");
  await page.getByTestId("kill-switch-engage").click();
  await page.getByTestId("kill-switch-reason").fill("e2e stop");
  await page.getByTestId("kill-switch-modal-confirm").dblclick();
  await expect(page.getByTestId("kill-switch-card")).toHaveAttribute("data-state", "ON");
  expect(api.callsTo("killSwitch")).toHaveLength(1);
});

test("kill switch: still usable when the overview cannot be read, and no value is made up", async ({ page, api, audit }) => {
  audit.expected.push(/status of 503/, /^503 GET .*\/overview$/);
  api.faults.set("overview", fail(503, "SERVICE_UNAVAILABLE"));
  await page.goto("/");
  await expect(page.getByTestId("error-state")).toBeVisible();
  await expect(page.getByTestId("neon-cu-card")).toHaveCount(0);
  await expect(page.getByTestId("kill-switch-fallback")).toBeVisible();
  await page.getByTestId("kill-switch-engage").click();
  await ui.confirmWithReason(page, "kill-switch-modal", "kill-switch-reason", "e2e stop");
  expect(bodies(api.callsTo("killSwitch"))).toEqual([{ engaged: true, reason: "e2e stop" }]);
});

// Each gate unfolds its own layers; the All / Enforced / Declined filter is checked in the next test.
test("gates: every gate unfolds its own layers, marked enforced or declined", async ({ page, api }) => {
  await page.goto("/gates");
  const { gates } = api.gatesBody();
  expect(gates.flatMap((g) => g.layers)).toHaveLength(54);
  for (const g of gates) {
    const box = page.getByTestId(`gate-${g.gate}`);
    const enforced = g.layers.filter((l) => l.status === "PROTECTIVE").length;
    await expect(page.getByTestId(`gate-${g.gate}-status`)).toHaveText(`${enforced} enforced, ${g.layers.length - enforced} declined`);
    await expect(box.getByRole("listitem").filter({ visible: true })).toHaveCount(0);
    await box.locator("summary").click();
    const rows = box.getByRole("listitem").filter({ visible: true });
    await expect(rows).toHaveCount(g.layers.length);
    for (const l of g.layers) {
      await expect(rows.filter({ hasText: l.layer_id })).toContainText(l.status === "PROTECTIVE" ? "Enforced" : "Declined");
    }
  }
});

test("gates: the All / Enforced / Declined filter shows the right layers and survives a reload", async ({ page, api }) => {
  await page.goto("/gates");
  const layers = api.gatesBody().gates.flatMap((g) => g.layers);
  const enforced = layers.filter((l) => l.status === "PROTECTIVE").length;
  const count = page.getByTestId("gate-filter-count");
  await expect(page.getByTestId("gate-filter")).toBeVisible();
  await expect(count).toHaveText(`${layers.length} of ${layers.length} layers`);
  for (const [f, n] of [["enforced", enforced], ["declined", layers.length - enforced], ["all", layers.length]] as const) {
    await page.getByTestId(`gate-filter-${f}`).click();
    await expect(page.getByTestId(`gate-filter-${f}`)).toHaveAttribute("aria-pressed", "true");
    await expect(count).toHaveText(`${n} of ${layers.length} layers`);
    expect(await horizontalOverflow(page), `filter ${f} fits the screen`).toEqual([]);
  }
  await page.getByTestId("gate-filter-declined").click();
  await expect(page).toHaveURL(/\?layers=declined$/);
  await page.reload();
  await expect(page.getByTestId("gate-filter-declined")).toHaveAttribute("aria-pressed", "true");
  await expect(count).toHaveText(`${layers.length - enforced} of ${layers.length} layers`);
});

test("gates: pause a running channel, then resume it", async ({ page, api }) => {
  await page.goto("/gates");
  await expect(page.getByTestId("channel-state-mail")).toHaveText("Running");
  await page.getByTestId("channel-toggle-mail").click();
  expect(await horizontalOverflow(page), "dialog fits the screen").toEqual([]);
  await ui.confirmWithReason(page, "channel-modal", "channel-reason", "e2e pause");
  await expect(page.getByTestId("channel-state-mail")).toHaveText("Paused");
  expect(api.state.pauses.map((p) => p.paused), "only mail changed").toEqual([true, false, true]);
  await page.getByTestId("channel-toggle-mail").click();
  await ui.confirmWithReason(page, "channel-modal", "channel-reason", "e2e resume");
  await expect(page.getByTestId("channel-state-mail")).toHaveText("Running");
  expect(api.callsTo("channelPause")).toMatchObject([
    { params: { channel: "mail" }, body: { action: "PAUSE", reason: "e2e pause" }, status: 200 },
    { params: { channel: "mail" }, body: { action: "RESUME", reason: "e2e resume" }, status: 200 },
  ]);
});

test("reconciliation: only the action the provider check supports is unlocked", async ({ page, api }) => {
  await page.goto("/reconciliation");
  for (const [n, check, confirm, abort] of [["001", "Sent", true, false], ["002", "Not sent", false, true], ["003", "No answer yet", false, false]] as const) {
    await expect(page.getByTestId(`check-job-recon-${n}`)).toHaveText(check);
    await expect(page.getByTestId(`confirm-job-recon-${n}`)).toBeEnabled({ enabled: confirm });
    await expect(page.getByTestId(`abort-job-recon-${n}`)).toBeEnabled({ enabled: abort });
  }
  await page.getByTestId("abort-job-recon-001").click({ force: true });
  await page.getByTestId("confirm-job-recon-003").click({ force: true });
  await expect(page.getByTestId("resolve-modal"), "a locked button opens nothing").toHaveCount(0);
  expect(api.callsTo("reconciliationResolve")).toEqual([]);
});

for (const c of [
  { label: "confirm", job: "job-recon-001", button: "confirm", action: "CONFIRM", key: "a", other: "job-recon-002" },
  { label: "safe abort", job: "job-recon-002", button: "abort", action: "SAFE_ABORT", key: "b", other: "job-recon-001" },
]) {
  test(`reconciliation: ${c.label} settles one job and leaves the others`, async ({ page, api }) => {
    await page.goto("/reconciliation");
    await page.getByTestId(`${c.button}-${c.job}`).click();
    expect(await horizontalOverflow(page), "dialog fits the screen").toEqual([]);
    await ui.confirmWithReason(page, "resolve-modal", "resolve-reason", "e2e settle");
    await expect(page.getByTestId(`job-${c.job}`)).toHaveCount(0);
    await expect(page.getByTestId(`job-${c.other}`)).toBeVisible();
    await expect(page.getByTestId("job-job-recon-003")).toBeVisible();
    expect(api.callsTo("reconciliationResolve")).toMatchObject([{
      params: { job_id: c.job }, body: { action: c.action, idempotency_key: `ik_${c.key.repeat(64)}`, reason: "e2e settle" }, status: 200,
    }]);
  });
}

test("reconciliation: a refusal by the API is shown and the job stays", async ({ page, api, audit }) => {
  audit.expected.push(/status of 409/, /^409 POST .*\/resolve$/);
  await page.goto("/reconciliation");
  await page.getByTestId("confirm-job-recon-001").click();
  api.state.queue[0]!.provider_check = "NOT_SENT"; // the provider's answer changed after the page loaded
  await page.getByTestId("resolve-reason").fill("e2e settle");
  await page.getByTestId("resolve-modal-confirm").click();
  await expect(ui.modal(page, "resolve-modal").error).toContainText("Nothing was changed");
  await page.getByTestId("resolve-modal-cancel").click();
  await expect(page.getByTestId("job-job-recon-001")).toBeVisible();
});

test("approvals: approval needs a review first and uses its one-time token", async ({ page, api }) => {
  await page.goto("/approvals");
  await expect(page.getByTestId("approve-hitl_001"), "locked before review").toBeDisabled();
  await page.getByTestId("review-hitl_001").click();
  await expect(page.getByTestId("token-value-hitl_001")).toHaveText(REVIEW_TOKEN);
  await expect(page.getByTestId("approve-hitl_002"), "the token is for one ticket").toBeDisabled();
  expect(page.url(), "the token never enters the address").not.toContain(REVIEW_TOKEN);
  await page.getByTestId("approve-hitl_001").click();
  expect(await horizontalOverflow(page), "dialog fits the screen").toEqual([]);
  await page.getByTestId("approval-modal-confirm").click();
  await expect(page.getByTestId("closed-hitl_001")).toContainText("Approved");
  await expect(page.getByTestId("ticket-hitl_001")).toHaveCount(0);
  await expect(page.getByTestId("token-value-hitl_001")).toHaveCount(0);
  expect(bodies(api.callsTo("approvalAction"))).toEqual([{ action: "REQUEST_TOKEN" }, { action: "APPROVE", review_token: REVIEW_TOKEN }]);
  expect(api.state.tickets.map((t) => t.state)).toEqual(["APPROVED", "OPEN"]);
});

test("approvals: abort releases the locks of one ticket and leaves the other", async ({ page, api }) => {
  await page.goto("/approvals");
  await page.getByTestId("abort-hitl_001").click();
  await ui.confirmWithReason(page, "approval-modal", "approval-reason", "e2e abort");
  await expect(page.getByTestId("closed-hitl_001")).toContainText("Aborted");
  await expect(page.getByTestId("ticket-hitl_002")).toBeVisible();
  expect(bodies(api.callsTo("approvalAction"))).toEqual([{ action: "ABORT_RELEASE_LOCKS", reason: "e2e abort" }]);
  expect(api.state.tickets.map((t) => t.state)).toEqual(["ABORTED", "OPEN"]);
});

test("onboarding: submits only with a channel, a clean reference and the owner's authorization", async ({ page, api }) => {
  await page.goto("/channels");
  await page.getByTestId("onboarding-open").click();
  const m = ui.modal(page, "onboarding-modal");
  await expect(m.box).toBeVisible();
  await page.getByTestId("onboarding-channel").selectOption("mail");
  await page.getByTestId("onboarding-account").fill("acct-demo-01");
  expect(await horizontalOverflow(page), "dialog fits the screen").toEqual([]);
  await expect(m.confirm, "locked without authorization").toBeDisabled();
  await page.getByTestId("onboarding-owned").check();
  await page.getByTestId("onboarding-account").fill("someone@example.com");
  await expect(m.confirm, "an e-mail address is not a reference").toBeDisabled();
  await page.getByTestId("onboarding-account").fill("acct-demo-01");
  await m.confirm.click();
  await expect(m.box).toHaveCount(0);
  await expect(page.getByTestId("onboarding-result")).toContainText("acct-demo-01");
  expect(api.callsTo("onboardingStart")).toMatchObject([
    { body: { channel: "mail", account_ref: "acct-demo-01", owner_authorized: true }, status: 202 },
  ]);
});
