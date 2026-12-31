// HTTP surface, auth, fail-closed behaviour, latency and single-threaded serialisation.
import { SELF, env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

const SYNC = `Bearer ${env.EAC_SYNC_TOKEN}`;
const REVAL = `Bearer ${env.EAC_REVALIDATE_TOKEN}`;

async function post(path: string, body: unknown, auth: string | null = path === "/sync" ? SYNC : REVAL) {
  const headers: Record<string, string> = { "content-type": "application/json", "x-eac-nonce": "0".repeat(32),
    "x-eac-tenant": "default" };
  if (auth) headers.authorization = auth;
  const res = await SELF.fetch(`https://eac.test${path}`, { method: "POST", headers, body: JSON.stringify(body) });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

const lock = (job: string, token: number) => ({
  prospect_key: "p1", job_id: job, fencing_token: token, expires_at_ms: Date.now() + 60_000,
});
const req = (over: Record<string, unknown> = {}) => ({
  job_id: "j1", prospect_key: "p1", contact_hmac: "h-ok", fencing_token: 3, suppression_version: 0, ...over,
});
const fresh = (extra: Record<string, unknown> = {}) => ({
  watermark_ms: Date.now(), suppression_version: 0, ...extra,
});

describe("auth and routing", () => {
  it("rejects missing or wrong bearer tokens", async () => {
    expect((await post("/sync", fresh(), null)).status).toBe(401);
    expect((await post("/sync", fresh(), REVAL)).status).toBe(401);
    expect((await post("/revalidate", req(), SYNC)).status).toBe(401);
    expect((await post("/revalidate", req(), "Bearer short")).status).toBe(401);
  });

  it("rejects unknown routes, methods and bad json", async () => {
    expect((await SELF.fetch("https://eac.test/nope", { method: "POST" })).status).toBe(404);
    expect((await SELF.fetch("https://eac.test/sync", { method: "GET" })).status).toBe(405);
    const bad = await SELF.fetch("https://eac.test/sync", {
      method: "POST", headers: { authorization: SYNC }, body: "{not json",
    });
    expect(bad.status).toBe(400);
    expect((await post("/sync", { watermark_ms: "x", suppression_version: 0 })).status).toBe(400);
  });
});

describe("fail closed", () => {
  it("never synced -> HOLD NO_WATERMARK", async () => {
    expect((await post("/revalidate", req())).body).toEqual({ verdict: "HOLD", reason: "NO_WATERMARK" });
  });

  it("stale watermark -> HOLD", async () => {
    await post("/sync", { watermark_ms: Date.now() - 200_000, suppression_version: 0, locks_upsert: [lock("j1", 3)] });
    expect((await post("/revalidate", req())).body).toEqual({ verdict: "HOLD", reason: "STALE_WATERMARK" });
  });

  it("kill switch -> DENY", async () => {
    await post("/sync", fresh({ locks_upsert: [lock("j1", 3)], kill_switch: true }));
    expect((await post("/revalidate", req())).body).toEqual({ verdict: "DENY", reason: "KILL_SWITCH" });
  });

  it("malformed revalidate -> DENY BAD_REQUEST", async () => {
    await post("/sync", fresh());
    expect((await post("/revalidate", { job_id: "j1" })).body).toEqual({ verdict: "DENY", reason: "BAD_REQUEST" });
  });
});

describe("end to end", () => {
  it("allow, then opt-out push flips to DENY, stale fence DENY", async () => {
    await post("/sync", fresh({ locks_upsert: [lock("j1", 3)] }));
    expect((await post("/revalidate", req())).body).toEqual({ verdict: "ALLOW", reason: "OK" });
    expect((await post("/revalidate", req({ fencing_token: 2 }))).body).toEqual({ verdict: "DENY", reason: "STALE_FENCE" });
    await post("/sync", fresh({ suppression_version: 1, suppress: ["h-ok"] }));
    expect((await post("/revalidate", req({ suppression_version: 1 }))).body)
      .toEqual({ verdict: "DENY", reason: "SUPPRESSED" });
  });

  it("local revalidate RPC is under 50 ms (median of 30)", async () => {
    await post("/sync", fresh({ locks_upsert: [lock("j1", 3)] }));
    const times: number[] = [];
    for (let i = 0; i < 30; i++) {
      const t0 = performance.now();
      const r = await post("/revalidate", req());
      times.push(performance.now() - t0);
      expect(r.body.verdict).toBe("ALLOW");
    }
    times.sort((a, b) => a - b);
    expect(times[15]!).toBeLessThan(50);
  });
});

describe("single-threaded serialisation", () => {
  it("concurrent out-of-order pushes converge to the max version and watermark", async () => {
    const base = Date.now();
    const order = Array.from({ length: 40 }, (_, i) => i + 1).sort((a, b) => ((a * 7919) % 41) - ((b * 7919) % 41));
    const results = await Promise.all(order.map((v) =>
      post("/sync", { watermark_ms: base + v, suppression_version: v, suppress: [`h${v}`] })));
    expect(results.every((r) => r.status === 200)).toBe(true);
    const done = await post("/sync", { watermark_ms: base, suppression_version: 0 });
    expect(done.body).toMatchObject({ ok: true, suppression_version: 40, watermark_ms: base + 40 });
  });

  it("revalidates racing a suppress push see either before or after, never a mix", async () => {
    await post("/sync", fresh({ locks_upsert: [lock("j1", 3)] }));
    const racers = Array.from({ length: 20 }, (_, i) =>
      i === 10 ? post("/sync", fresh({ suppression_version: 1, suppress: ["h-ok"] }))
               : post("/revalidate", req()));
    const out = await Promise.all(racers);
    for (const [i, r] of out.entries()) {
      if (i === 10) continue;
      expect(["ALLOW:OK", "DENY:SUPPRESSED"]).toContain(`${r.body.verdict}:${r.body.reason}`);
    }
    expect((await post("/revalidate", req())).body.verdict).toBe("DENY");
  });
});
