import { expect, test as base } from "@playwright/test";
import { ControlApiMock, FIXED_NOW } from "../fixtures/control-api-fixtures";
import { PageAudit } from "./page-audit";

/** `api` = mocked Control API, `audit` = page health. Both are checked again after every test. */
export const test = base.extend<{ api: ControlApiMock; audit: PageAudit }>({
  api: [async ({ page, baseURL }, use) => {
    const api = new ControlApiMock(new URL(baseURL!).origin);
    await page.clock.setFixedTime(FIXED_NOW); // 15-minute tickets stay live
    await api.install(page);
    await use(api);
    expect(api.problems, "requests and fixtures follow the API contract").toEqual([]);
  }, { auto: true }],
  audit: [async ({ page }, use) => {
    const audit = new PageAudit(page);
    await use(audit);
    expect(audit.consoleErrors, "console errors").toEqual([]);
    expect(audit.pageErrors, "uncaught page errors").toEqual([]);
    expect(audit.networkFailures, "failed network responses").toEqual([]);
  }, { auto: true }],
});
export { expect };
