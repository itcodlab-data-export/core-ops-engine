/** Page health checks: console errors, page errors, failed network, overflow, pulsing dots, banned design marks. */
import type { Page } from "@playwright/test";

export class PageAudit {
  readonly consoleErrors: string[] = [];
  readonly pageErrors: string[] = [];
  readonly networkFailures: string[] = [];

  /** Failures a spec causes on purpose, such as the signed-out 401. Matched against console text and "<status> <method> <url>". */
  readonly expected: RegExp[] = [];

  constructor(page: Page) {
    const known = (text: string) => this.expected.some((re) => re.test(text));
    page.on("console", (m) => { if (m.type() === "error" && !known(m.text())) this.consoleErrors.push(m.text()); });
    page.on("pageerror", (e) => this.pageErrors.push(String(e)));
    const answeredNoContent = new WeakSet<object>();
    page.on("response", (r) => {
      if (r.status() === 204) answeredNoContent.add(r.request());
      const line = `${r.status()} ${r.request().method()} ${r.url()}`;
      if (r.status() >= 400 && !known(line)) this.networkFailures.push(line);
    });
    page.on("requestfailed", (r) => {
      const why = r.failure()?.errorText ?? "failed";
      // Next.js cancels its own link prefetches; that is not a failed response.
      const prefetch = r.headers()["rsc"] !== undefined || new URL(r.url()).searchParams.has("_rsc");
      // Current Chromium also reports a fetch that already got its 204 (no body) as ERR_ABORTED; the answer arrived.
      const answered = answeredNoContent.has(r);
      if (!((prefetch || answered) && why.includes("ERR_ABORTED"))) this.networkFailures.push(`${why} ${r.method()} ${r.url()}`);
    });
  }
}

/** Empty when nothing is wider than the viewport; otherwise names what sticks out. */
export function horizontalOverflow(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const roots = [document.documentElement, document.body];
    const wide = roots.filter((el) => el.scrollWidth > el.clientWidth);
    if (!wide.length) return [];
    const limit = document.documentElement.clientWidth;
    const culprits = [...document.body.querySelectorAll("*")]
      .filter((el) => el.getBoundingClientRect().right > limit + 0.5)
      .slice(0, 5).map((el) => `<${el.tagName.toLowerCase()} class="${el.getAttribute("class") ?? ""}">`);
    return [...wide.map((el) => `${el.tagName}: scrollWidth ${el.scrollWidth} > clientWidth ${el.clientWidth}`), ...culprits];
  });
}

/** Elements with a pulse / ping / blink class, or an endless animation with such a name (also on ::before / ::after). */
export function pulsingElements(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const banned = /(^|[-_:])(pulse|pulsing|ping|blink|blinking)([-_]|$)/i;
    const hits: string[] = [];
    for (const el of document.querySelectorAll("*")) {
      const cls = [...el.classList].find((c) => banned.test(c));
      const anim = [null, "::before", "::after"].map((p) => getComputedStyle(el, p))
        .find((s) => banned.test(s.animationName) && s.animationIterationCount.includes("infinite"));
      if (cls || anim) hits.push(`<${el.tagName.toLowerCase()}> ${cls ?? anim?.animationName}`);
    }
    return hits;
  });
}

/** Personal names are never written in this public repo: they come from E2E_DENY_NAMES="a,b" at run time. */
export function denyNames(env: Record<string, string | undefined> = process.env): string[] {
  return (env.E2E_DENY_NAMES ?? "").split(",").map((n) => n.trim()).filter(Boolean);
}

/** Banned colours (as painted), utility classes, icons and personal names. Same list as C4's static design gate. */
export function bannedMarks(page: Page, names: string[] = denyNames()): Promise<string[]> {
  return page.evaluate((names) => {
    const colors = ["250, 249, 246", "245, 244, 239", "217, 119, 87", "204, 120, 92"].map((c) => new RegExp(`rgba?\\(${c}[,)]`));
    const classes = /(^|:)(bg|text|border|from|via|to)-(amber|orange|stone)-\d{2,3}$|terracotta/;
    const icons = /sparkle|wand/i;
    const hits: string[] = [];
    for (const el of document.querySelectorAll("*")) {
      const tag = `<${el.tagName.toLowerCase()}>`;
      const s = getComputedStyle(el);
      const painted = [s.color, s.backgroundColor, s.backgroundImage, s.fill, s.stroke, s.boxShadow, s.outlineColor,
        s.borderTopColor, s.borderRightColor, s.borderBottomColor, s.borderLeftColor].join(" ");
      if (colors.some((c) => c.test(painted))) hits.push(`${tag} colour ${painted}`);
      for (const c of el.classList) if (classes.test(c) || icons.test(c)) hits.push(`${tag} class ${c}`);
    }
    if (/[\u2728\u{1FA84}]/u.test(document.body.innerText)) hits.push("icon character");
    const text = `${document.title} ${document.body.innerText}`.toLowerCase();
    if (names.some((n) => text.includes(n.toLowerCase()))) hits.push("personal name");
    return hits;
  }, names);
}
