// Proves the layout audit can fail: each defect below must be caught. Needs no dashboard.
import { expect, test, type Page } from "@playwright/test";
import { PageAudit, bannedMarks, horizontalOverflow, pulsingElements } from "../support/page-audit";

async function open(page: Page, body: string): Promise<PageAudit> {
  const audit = new PageAudit(page);
  await page.route("http://app.test/**", (r) => new URL(r.request().url()).pathname === "/"
    ? r.fulfill({ contentType: "text/html", body: `<!doctype html><meta name=viewport content="width=device-width">${body}` })
    : r.fulfill({ status: 500, body: "" }));
  await page.goto("http://app.test/");
  return audit;
}

test("a clean page passes", async ({ page }) => {
  const a = await open(page, `<h1 class="shipping mapping">ok</h1><div style="overflow-x:auto"><div style="width:3000px">scrolls inside</div></div>`);
  expect(await horizontalOverflow(page)).toEqual([]);
  expect(await pulsingElements(page)).toEqual([]);
  expect(await bannedMarks(page)).toEqual([]);
  expect([...a.consoleErrors, ...a.pageErrors, ...a.networkFailures]).toEqual([]);
});

test("overflow is caught, also when overflow-x is hidden", async ({ page }) => {
  await open(page, `<div class="wide" style="width:3000px">x</div>`);
  expect((await horizontalOverflow(page)).join()).toContain("wide");
  await page.addStyleTag({ content: "html, body { overflow-x: hidden }" });
  expect(await horizontalOverflow(page)).not.toEqual([]);
});

test("pulsing dots are caught by class and by animation", async ({ page }) => {
  await open(page, `<style>@keyframes pulse{50%{opacity:0}} .dot::after{content:"";animation:pulse 1s infinite}</style>
    <i class="animate-pulse"></i><i class="md:animate-ping"></i><i class="dot"></i>`);
  expect(await pulsingElements(page)).toHaveLength(3);
});

test("banned colours, classes, icons and names are caught", async ({ page }) => {
  await open(page, `<p style="color:#d97757">a</p><p style="background:rgba(250,249,246,.5)">b</p><p class="md:bg-amber-500">c</p>
    <svg class="lucide-sparkles"></svg><p>By Quinn Testname</p>`);
  expect(await bannedMarks(page, ["quinn testname"])).toHaveLength(5);
});

test("console errors, page errors and failed responses are caught", async ({ page }) => {
  const a = await open(page, `<script>console.error("boom"); fetch("/data"); setTimeout(() => { throw new Error("bang") })</script>`);
  await expect.poll(() => a.consoleErrors.join()).toContain("boom");
  await expect.poll(() => a.pageErrors.join()).toContain("bang");
  await expect.poll(() => a.networkFailures.join()).toContain("500 GET http://app.test/data");
});
