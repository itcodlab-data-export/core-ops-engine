import type { Page } from "@playwright/test";
import { bannedMarks, horizontalOverflow, pulsingElements } from "../support/page-audit";
import { expect, test } from "../support/test";
import { ROUTES } from "../support/ui";

async function expectClean(page: Page) {
  expect(await horizontalOverflow(page), "horizontal overflow").toEqual([]);
  expect(await pulsingElements(page), "pulsing dots").toEqual([]);
  expect(await bannedMarks(page), "banned colours, icons and names").toEqual([]);
}

// Runs once per project, so all 6 routes are audited at 1440x900 and at 375x812.
// Console errors, page errors and failed responses are asserted by the `audit` fixture after every test.
for (const r of ROUTES) {
  test(`layout audit ${r.path}`, async ({ page, api }) => {
    const res = await page.goto(r.path);
    expect(res?.status(), "route is served").toBe(200);
    expect(new URL(page.url()).pathname, "no redirect to another page").toBe(r.path);

    // Not a blank shell: the page asked for its own data and rendered it.
    await expect(page.getByTestId("page-title")).toHaveText(r.title);
    await expect(page.getByTestId("loaded-at")).toContainText("Loaded");
    expect(api.callsTo(r.reads).length, `page reads ${r.reads}`).toBeGreaterThan(0);
    for (const id of r.landmarks) await expect(page.getByTestId(id), id).toBeVisible();
    await expect(page.getByTestId("error-state")).toHaveCount(0);
    await page.waitForLoadState("networkidle");
    await expectClean(page);
  });
}

test("layout audit: gate layers unfolded, menu open", async ({ page, isMobile }) => {
  await page.goto("/gates");
  await expect(page.getByTestId("gate-matrix")).toBeVisible();
  for (const summary of await page.getByTestId("gate-matrix").locator("summary").all()) await summary.click();
  await expect(page.getByText("SH-54", { exact: true })).toBeVisible();
  if (isMobile) await page.getByTestId("nav-toggle").click();
  await expect(page.getByTestId("nav-ops")).toBeVisible();
  await expectClean(page);
});

test("layout audit: sign-in form", async ({ page, api, audit }) => {
  api.signedIn = false;
  audit.expected.push(/status of 401/, /^401 GET .*\/overview$/);
  await page.goto("/");
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await expectClean(page);
});

test("navigation reaches all 6 routes from the menu", async ({ page, isMobile }) => {
  await page.goto("/");
  for (const r of [...ROUTES.slice(1), ROUTES[0]!]) {
    if (isMobile) await page.getByTestId("nav-toggle").click();
    await page.getByTestId(r.nav).click();
    await expect(page).toHaveURL((u) => u.pathname === r.path);
    await expect(page.getByTestId("page-title")).toHaveText(r.title);
    await expect(page.getByTestId("loaded-at")).toContainText("Loaded");
    if (isMobile) await expect(page.getByTestId(r.nav), "menu closes after a tap").toBeHidden();
    else await expect(page.getByTestId(r.nav)).toHaveAttribute("aria-current", "page");
  }
});
