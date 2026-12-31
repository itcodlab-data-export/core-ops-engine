import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ApprovalsScreen } from "@/components/screens/approvals";
import { ChannelsScreen } from "@/components/screens/channels";
import { GatesScreen } from "@/components/screens/gates";
import { OpsScreen } from "@/components/screens/ops";
import { OverviewScreen } from "@/components/screens/overview";
import { ReconciliationScreen } from "@/components/screens/reconciliation";
import { SiteHeader } from "@/components/site-header";
import { useTestApi } from "./helpers";

const id = (x: string) => screen.findByTestId(x);
const click = async (x: string) => userEvent.click(await id(x));
const type = async (x: string, text: string) => userEvent.type(await id(x), text);

describe("every screen", () => {
  it.each([["overview", OverviewScreen], ["gates", GatesScreen], ["reconciliation", ReconciliationScreen], ["approvals", ApprovalsScreen], ["channels", ChannelsScreen], ["ops", OpsScreen]] as const)(
    "%s: loading, then error without values, then data on Refresh, and no reads on its own", async (name, Screen) => {
      const api = useTestApi();
      api.override.next = () => new Response("{}", { status: 503 });
      render(<Screen />);
      expect(screen.getByTestId("loading-state")).toBeTruthy();
      expect((await id("error-state")).textContent).toContain("503");
      api.override.next = null;
      await click("refresh-button");
      await waitFor(() => expect(screen.queryByTestId("error-state")).toBeNull());
      await waitFor(() => expect(screen.getByTestId("loaded-at").textContent).toContain("IST"));
      expect(api.calls).toHaveLength(name === "ops" ? 4 : 2);
    });

  it("asks for a sign-in on 401, then loads", async () => {
    const api = useTestApi();
    api.override.next = () => new Response('{"error":{"code":"UNAUTHENTICATED"}}', { status: 401 });
    render(<OverviewScreen />);
    await id("sign-in");
    expect(screen.queryByTestId("kill-switch-fallback")).toBeNull();
    await type("sign-in-token", "t".repeat(32));
    api.override.next = () => {
      const last = api.calls.at(-1)!;
      expect(last).toMatchObject({ method: "POST", path: "/session", body: { token: "t".repeat(32) } });
      api.override.next = null;
      return new Response(null, { status: 204 });
    };
    await click("sign-in-submit");
    await id("kill-switch-card");
    expect(screen.queryByTestId("sign-in")).toBeNull();
  });

  it("marks old values when a refresh fails", async () => {
    const api = useTestApi();
    render(<OverviewScreen />);
    await id("kill-switch-card");
    api.override.next = () => new Response("{}", { status: 500 });
    await click("refresh-button");
    expect((await id("stale-warning")).textContent).toContain("old");
    expect(screen.getByTestId("kill-switch-card")).toBeTruthy();
  });

  it("header links all six routes", () => {
    render(<SiteHeader />);
    expect(screen.getAllByRole("link", { hidden: true }).map((a) => a.getAttribute("href"))).toEqual(["/", "/", "/gates", "/reconciliation", "/approvals", "/channels", "/ops"]);
  });
});

describe("overview", () => {
  it("stops all sending only after a reason and a confirm", async () => {
    const api = useTestApi();
    render(<OverviewScreen />);
    await click("kill-switch-engage");
    expect((await id("kill-switch-modal-confirm")).hasAttribute("disabled")).toBe(true);
    await type("kill-switch-reason", "drill");
    expect(api.posts()).toHaveLength(0);
    await click("kill-switch-modal-confirm");
    await waitFor(() => expect(screen.getByTestId("kill-switch-state").textContent).toContain("On."));
    expect(api.posts()[0]!.body).toEqual({ engaged: true, reason: "drill" });
    expect(screen.queryByTestId("kill-switch-modal")).toBeNull();
  });
  it("needs the typed word to allow sending again", async () => {
    const api = useTestApi((s) => { s.overview.kill_switch = { state: "ON", engaged: true, changed_at: null }; });
    render(<OverviewScreen />);
    await click("kill-switch-release");
    await type("kill-switch-reason", "ok now");
    await click("kill-switch-modal-confirm");
    expect(api.posts()).toHaveLength(0);
    await type("kill-switch-modal-phrase", "RESUME");
    await click("kill-switch-modal-confirm");
    await waitFor(() => expect(api.posts()[0]?.body.engaged).toBe(false));
  });
  it("keeps the stop button when the status cannot be read", async () => {
    const api = useTestApi();
    api.override.next = () => new Response("{}", { status: 500 });
    render(<OverviewScreen />);
    await id("kill-switch-fallback");
    api.override.next = null;
    await click("kill-switch-engage");
    await type("kill-switch-reason", "status down");
    await click("kill-switch-modal-confirm");
    await waitFor(() => expect(api.state.overview.kill_switch.engaged).toBe(true));
  });
  it("treats an unknown switch as on, and can still stop everything", async () => {
    useTestApi((s) => { s.overview.kill_switch = { state: "UNKNOWN", engaged: true, changed_at: null }; });
    render(<OverviewScreen />);
    expect((await id("kill-switch-state")).textContent).toBe("State unknown, treated as on.");
    expect(screen.getByTestId("kill-switch-engage")).toBeTruthy();
    expect(screen.getByTestId("kill-switch-release")).toBeTruthy();
  });
  it("keeps the dialog open when the API did not apply the change", async () => {
    const api = useTestApi();
    render(<OverviewScreen />);
    await click("kill-switch-engage");
    await type("kill-switch-reason", "drill");
    const audit = { audit_id: "a", action: "x", target: "g", actor: "c", role: "ADMIN", reason: "drill", recorded_at: "2026-12-31T00:00:00Z" };
    api.override.next = () => Response.json({ engaged: false, sync: "PUSHED", audit });
    await click("kill-switch-modal-confirm");
    expect((await id("kill-switch-modal-error")).textContent).toContain("did not apply");
  });
});

describe("gates", () => {
  it("lists all ten checks and shows a missing one as unknown", async () => {
    useTestApi((s) => { s.gates.deliverability.pop(); });
    render(<GatesScreen />);
    await id("deliverability");
    expect(screen.getAllByTestId(/^check-CD-/)).toHaveLength(10);
    expect(screen.getByTestId("check-CD-10").textContent).toContain("Unknown");
    expect(screen.getByTestId("gate-1-status").textContent).toBe("2 enforced, 1 declined");
  });
  const shownLayers = () => screen.queryAllByTestId(/^layer-SH-/).map((el) => el.getAttribute("data-testid")!.slice(6));
  it("filters the layers by status, unfolds the matches and keeps each gate's full count", async () => {
    useTestApi();
    render(<GatesScreen />);
    await id("gate-matrix");
    expect(screen.getByTestId("gate-filter-all").getAttribute("aria-pressed")).toBe("true");
    expect(shownLayers()).toEqual(["SH-12", "SH-50", "SH-05", "SH-15", "SH-25", "SH-26"]);

    await click("gate-filter-declined");
    expect(shownLayers()).toEqual(["SH-05"]);
    expect(screen.getByTestId("gate-filter-count").textContent).toBe("1 of 6 layers");
    expect(screen.getByTestId("gate-1").querySelector("details")!.open).toBe(true);
    expect(screen.getByTestId("gate-1-status").textContent).toBe("2 enforced, 1 declined");
    expect(screen.getByTestId("gate-2").textContent).toContain("No declined layers in this gate");
    expect(window.location.search).toBe("?layers=declined");

    await click("gate-filter-enforced");
    expect(shownLayers()).toEqual(["SH-12", "SH-50", "SH-15", "SH-25", "SH-26"]);
    await click("gate-filter-all");
    expect(shownLayers()).toHaveLength(6);
    expect(window.location.search).toBe("");
    expect(screen.getByTestId("gate-1").querySelector("details")!.open).toBe(false);
  });
  it.each([["?layers=declined", "declined"], ["?layers=enforced", "enforced"], ["?layers=%3Cscript%3E", "all"], ["", "all"]])(
    "opens %s with the filter %s", async (search, active) => {
      window.history.replaceState(null, "", `/gates${search}`);
      useTestApi();
      render(<GatesScreen />);
      await waitFor(() => expect(screen.getByTestId(`gate-filter-${active}`).getAttribute("aria-pressed")).toBe("true"));
      window.history.replaceState(null, "", "/");
    });
  it("keeps the filter after a refresh and sends nothing", async () => {
    const api = useTestApi();
    render(<GatesScreen />);
    await click("gate-filter-declined");
    await click("refresh-button");
    await waitFor(() => expect(api.calls).toHaveLength(2));
    expect(shownLayers()).toEqual(["SH-05"]);
    expect(api.posts()).toHaveLength(0);
    window.history.replaceState(null, "", "/");
  });
  it("shows a safety lock mismatch", async () => {
    useTestApi((s) => { s.gates.safety_guard.status = "SAFETY_LOCK_MISMATCH"; });
    render(<GatesScreen />);
    expect((await id("safety-lock-badge")).textContent).toBe("Safety lock mismatch");
  });
  it("resumes a paused channel", async () => {
    const api = useTestApi();
    render(<GatesScreen />);
    await click("channel-toggle-api");
    await type("channel-reason", "done");
    await click("channel-modal-confirm");
    await waitFor(() => expect(screen.getByTestId("channel-state-api").textContent).toBe("Running"));
    expect(api.posts()[0]).toMatchObject({ path: "/api/v1/control/channels/api/pause", body: { action: "RESUME", reason: "done" } });
  });
});

describe("reconciliation", () => {
  it("offers only the action that the provider check supports", async () => {
    useTestApi();
    render(<ReconciliationScreen />);
    await id("reconciliation-table");
    const off = (x: string) => screen.getByTestId(x).hasAttribute("disabled");
    expect([off("confirm-job-1"), off("abort-job-1")]).toEqual([false, true]); // SENT
    expect([off("confirm-job-2"), off("abort-job-2")]).toEqual([true, false]); // NOT_SENT
    expect([off("confirm-job-3"), off("abort-job-3")]).toEqual([true, true]); // UNKNOWN
  });
  it.each([["confirm-job-1", "job-1", "CONFIRM"], ["abort-job-2", "job-2", "SAFE_ABORT"]])("%s sends the job's own key", async (button, job, action) => {
    const api = useTestApi();
    render(<ReconciliationScreen />);
    await click(button);
    await type("resolve-reason", "checked");
    await click("resolve-modal-confirm");
    await waitFor(() => expect(screen.queryByTestId(`job-${job}`)).toBeNull());
    expect(api.posts()[0]).toMatchObject({ path: `/api/v1/control/reconciliation/${job}/resolve`, body: { action, idempotency_key: `ik_${"a".repeat(64)}`, reason: "checked" } });
  });
});

describe("approvals", () => {
  it("lists the seven triggers and approves only with a token", async () => {
    const api = useTestApi();
    render(<ApprovalsScreen />);
    expect(await screen.findAllByTestId(/^trigger-[A-Z]/)).toHaveLength(7);
    expect(screen.getByTestId("approve-hitl_a1").hasAttribute("disabled")).toBe(true);
    await click("review-hitl_a1");
    await waitFor(() => expect(screen.getByTestId("approve-hitl_a1").hasAttribute("disabled")).toBe(false));
    expect(screen.getByTestId("token-value-hitl_a1").textContent).toBe("test-one-time-token");
    await click("approve-hitl_a1");
    await click("approval-modal-confirm");
    await id("approvals-empty");
    expect(api.posts().map((c) => c.body)).toEqual([{ action: "REQUEST_TOKEN" }, { action: "APPROVE", review_token: "test-one-time-token" }]);
  });
  it("aborts and reports the lock release", async () => {
    useTestApi();
    render(<ApprovalsScreen />);
    await click("abort-hitl_a1");
    await type("approval-reason", "opted out");
    await click("approval-modal-confirm");
    await waitFor(() => expect(screen.getByTestId("action-notice").textContent).toBe("Aborted and locks released."));
  });
  it("blocks review and approval on an expired ticket", async () => {
    useTestApi((s) => { s.approvals.tickets[0]!.deadline = new Date(Date.now() - 1000).toISOString(); });
    render(<ApprovalsScreen />);
    expect((await id("ttl-hitl_a1")).textContent).toContain("Expired");
    expect(screen.getByTestId("review-hitl_a1").hasAttribute("disabled")).toBe(true);
    expect(screen.getByTestId("approve-hitl_a1").hasAttribute("disabled")).toBe(true);
  });
});

describe("channels and ops", () => {
  it("starts onboarding only with ownership ticked and a plain reference", async () => {
    const api = useTestApi();
    render(<ChannelsScreen />);
    expect(await screen.findAllByTestId(/^adapter-(?!list)/)).toHaveLength(5);
    await click("onboarding-open");
    await userEvent.selectOptions(await id("onboarding-channel"), "mail");
    await type("onboarding-account", "a@b.test");
    await click("onboarding-owned");
    expect(screen.getByTestId("onboarding-modal-confirm").hasAttribute("disabled")).toBe(true);
    await userEvent.clear(screen.getByTestId("onboarding-account"));
    await type("onboarding-account", "sales_mail_01");
    await click("onboarding-modal-confirm");
    expect((await id("onboarding-result")).textContent).toContain("has to approve access");
    expect(api.posts()[0]!.body).toEqual({ channel: "mail", account_ref: "sales_mail_01", owner_authorized: true });
  });
  it("shows gaps in backups and the KV badge", async () => {
    useTestApi();
    render(<OpsScreen />);
    expect((await id("backup-HBC")).textContent).toContain("Never run");
    expect(screen.getByTestId("kv-badge").textContent).toBe("KV read-only, healthy");
  });
});
