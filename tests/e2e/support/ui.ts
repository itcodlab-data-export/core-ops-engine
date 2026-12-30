/** The dashboard's routes and `data-testid`s (docs/handoffs/c4_report.md). ONE place to edit if they change. */
import { expect, type Locator, type Page } from "@playwright/test";
import type { EndpointName } from "../fixtures/control-api-contract";

export const ROUTES: { path: string; nav: string; title: string; reads: EndpointName; landmarks: string[] }[] = [
  { path: "/", nav: "nav-overview", title: "Overview", reads: "overview",
    landmarks: ["kill-switch-card", "neon-cu-card", "eac-card", "watchdog-card"] },
  { path: "/gates", nav: "nav-gates", title: "Gates", reads: "gates",
    landmarks: ["safety-lock-badge", "gate-1", "gate-2", "gate-3", "gate-4", "rate-limits", "check-CD-01", "check-CD-10", "rollout"] },
  { path: "/reconciliation", nav: "nav-reconciliation", title: "Reconciliation", reads: "reconciliation",
    landmarks: ["reconciliation-queue", "policy-table", "ledger-table"] },
  { path: "/approvals", nav: "nav-approvals", title: "Approvals", reads: "approvals",
    landmarks: ["approval-queue", "trigger-CONSENT_CONFLICT", "closed-tickets"] },
  { path: "/channels", nav: "nav-channels", title: "Channels", reads: "channels",
    landmarks: ["onboarding-open", "warmup-tiers", "cooldown-tiers", "plugin-files", "adapter-mail"] },
  { path: "/ops", nav: "nav-ops", title: "Operations", reads: "ops",
    landmarks: ["backup-AMB", "backup-BDB", "backup-HBC", "restore-drills", "suppression-total", "inbound-log", "dev-ledger", "kv-badge"] },
];

export type Modal = "kill-switch-modal" | "channel-modal" | "resolve-modal" | "approval-modal" | "onboarding-modal";

/** An open confirmation dialog: its confirm button stays locked until the form is valid. */
export function modal(page: Page, id: Modal): { box: Locator; confirm: Locator; cancel: Locator; error: Locator } {
  return {
    box: page.getByTestId(id), confirm: page.getByTestId(`${id}-confirm`), cancel: page.getByTestId(`${id}-cancel`),
    error: page.getByTestId(`${id}-error`),
  };
}

/** Types a reason (checking that too short a one keeps the button locked), then confirms and waits for the dialog to close. */
export async function confirmWithReason(page: Page, id: Modal, reasonField: string, reason: string): Promise<void> {
  const m = modal(page, id);
  await expect(m.confirm, "locked without a reason").toBeDisabled();
  await page.getByTestId(reasonField).fill(" ab ");
  await expect(m.confirm, "locked with a two-letter reason").toBeDisabled();
  await page.getByTestId(reasonField).fill(reason);
  await m.confirm.click();
  await expect(m.box).toHaveCount(0);
}

export async function signIn(page: Page, token: string): Promise<void> {
  await page.getByTestId("sign-in-token").fill(token);
  await page.getByTestId("sign-in-submit").click();
}
