import { describe, expect, it } from "vitest";
import { type ApiError, controlApi } from "@/lib/control-api";
import { useTestApi } from "./helpers";

const P = "/api/v1/control";
const key = `ik_${"a".repeat(64)}`;

describe("endpoints", () => {
  const cases: Array<[string, () => Promise<unknown>, string, string, unknown]> = [
    ["overview", () => controlApi.overview(), "GET", "/overview", null],
    ["kill switch", () => controlApi.setKillSwitch({ engaged: true, reason: "drill" }), "POST", "/kill-switch", { engaged: true, reason: "drill" }],
    ["gates", () => controlApi.gates(), "GET", "/gates", null],
    ["pause", () => controlApi.setChannelPause("mail", { action: "PAUSE", reason: "drill" }), "POST", "/channels/mail/pause", { action: "PAUSE", reason: "drill" }],
    ["reconciliation", () => controlApi.reconciliation(), "GET", "/reconciliation", null],
    ["resolve", () => controlApi.resolve("job-2", { action: "SAFE_ABORT", idempotency_key: key, reason: "drill" }), "POST", "/reconciliation/job-2/resolve", { action: "SAFE_ABORT", idempotency_key: key, reason: "drill" }],
    ["approvals", () => controlApi.approvals(), "GET", "/approvals", null],
    ["approval action", () => controlApi.approvalAction("hitl_a1", { action: "REQUEST_TOKEN" }), "POST", "/approvals/hitl_a1/action", { action: "REQUEST_TOKEN" }],
    ["channels", () => controlApi.channels(), "GET", "/channels", null],
    ["onboarding", () => controlApi.startOnboarding({ channel: "mail", account_ref: "a", owner_authorized: true }), "POST", "/onboarding/start", { channel: "mail", account_ref: "a", owner_authorized: true }],
    ["ops", () => controlApi.ops(), "GET", "/ops", null],
  ];
  it.each(cases)("%s sends the agreed method, path and body", async (_n, run, method, path, body) => {
    const api = useTestApi();
    await run();
    expect(api.calls).toHaveLength(1);
    expect(api.calls[0]).toMatchObject({ method, path: P + path, body, init: { cache: "no-store" } });
  });
  it("escapes ids in the path", async () => {
    const api = useTestApi();
    await expect(controlApi.setChannelPause("a/../b", { action: "PAUSE", reason: "drill" })).rejects.toThrow("CHANNEL_NOT_FOUND");
    expect(api.calls[0]!.path).toBe(`${P}/channels/a%2F..%2Fb/pause`);
  });
});

describe("failures", () => {
  const caught = (p: Promise<unknown>) => p.then(() => { throw new Error("should fail"); }, (e: ApiError) => e);
  const stop = () => controlApi.setKillSwitch({ engaged: true, reason: "drill" });
  const DOUBT = "may or may not have been applied";

  it.each([[401, "signin"], [403, "forbidden"], [404, "http"], [500, "http"], [504, "timeout"]])("HTTP %i is %s", async (status, kind) => {
    const api = useTestApi();
    api.override.next = () => new Response("{}", { status });
    expect((await caught(controlApi.overview())).kind).toBe(kind);
  });
  it("explains a known code and shows an unknown one", async () => {
    const api = useTestApi();
    api.override.next = () => Response.json({ error: { code: "PROVIDER_CHECK_DISAGREES", fields: [] } }, { status: 409 });
    expect((await caught(controlApi.overview())).message).toContain("says the opposite");
    api.override.next = () => Response.json({ error: { code: "NEW_CODE", fields: [] } }, { status: 409 });
    expect((await caught(controlApi.overview())).message).toContain("HTTP 409 (NEW_CODE)");
  });
  it("says a write is in doubt only when it really is", async () => {
    const api = useTestApi();
    api.override.next = () => Promise.reject(new TypeError("failed"));
    expect((await caught(stop())).message).toContain(DOUBT);
    api.override.next = () => Response.json({ error: { code: "SERVICE_UNAVAILABLE" } }, { status: 503 });
    expect((await caught(stop())).message).toContain(DOUBT);
    api.override.next = () => new Response("<html>", { status: 200 });
    expect((await caught(stop())).message).toContain(DOUBT);
    api.override.next = () => Response.json({ error: { code: "SERVICE_NOT_CONFIGURED" } }, { status: 503 });
    expect((await caught(stop())).message).not.toContain(DOUBT);
    api.override.next = () => Response.json({ error: { code: "ROLE_NOT_ALLOWED" } }, { status: 403 });
    expect((await caught(stop())).message).not.toContain(DOUBT);
  });
  it("names the exact field when the shape is wrong", async () => {
    useTestApi((s) => { (s.overview.kill_switch as any).engaged = "no"; });
    expect(await caught(controlApi.overview())).toMatchObject({ kind: "contract", message: expect.stringContaining('"kill_switch.engaged": expected true or false') });
  });
  it("refuses a KV cache that is not read-only", async () => {
    useTestApi((s) => { (s.overview.kv_cache as any).read_only = false; });
    expect((await caught(controlApi.overview())).message).toContain("kv_cache.read_only");
  });
});
