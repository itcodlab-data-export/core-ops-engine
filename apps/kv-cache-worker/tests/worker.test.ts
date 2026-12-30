import { SELF, env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker, { AUTHORITY, BROWSER_TTL_S, ROUTES, type Env } from "../src/index";

const BASE = "https://cache.test";
const call = (path: string, init?: RequestInit) => SELF.fetch(BASE + path, init);
const code = async (r: Response) => ((await r.json()) as { error: string }).error;
const paths = [...ROUTES.keys()];
const MUTATIONS = ["POST", "PUT", "PATCH", "DELETE"];

const AUTHORITY_PATHS = [
  "/revalidate", "/permit", "/suppression", "/kill-switch", "/sync",
  "/permits/123", "/suppression/check", "/kill_switch", "/killswitch",
  "/cache/revalidate", "/cache/permit", "/cache/overview/kill-switch",
  "/REVALIDATE", "/%72evalidate", "//permit", "/cache%2Fpermit", "/revalidate/", "/revalidate?x=1",
];

describe("cache reads", () => {
  it("exposes exactly the three UI routes", () => {
    expect(paths).toEqual(["/cache/overview", "/cache/gates", "/cache/ops"]);
  });

  it.each([...ROUTES])("%s: empty KV is a miss", async (path) => {
    const miss = await call(path);
    expect(miss.status).toBe(404);
    expect(miss.headers.get("x-cache")).toBe("MISS");
    expect(miss.headers.get("cache-control")).toBe("no-store");
    expect(miss.headers.get("x-cache-authority")).toBe(AUTHORITY);
    expect(await code(miss)).toBe("cache_miss");
  });

  it.each([...ROUTES])("%s: hit carries the body, short TTL and authority header", async (path, key) => {
    await env.UI_CACHE.put(key, JSON.stringify({ from: key }));
    const hit = await call(path);
    expect(hit.status).toBe(200);
    expect(await hit.json()).toEqual({ from: key });
    expect(hit.headers.get("x-cache")).toBe("HIT");
    expect(hit.headers.get("cache-control")).toBe(`private, max-age=${BROWSER_TTL_S}`);
    expect(BROWSER_TTL_S).toBeLessThanOrEqual(60);
    expect(hit.headers.get("x-cache-authority")).toBe("READ_ONLY_NO_AUTH");
  });

  it.each(["{broken", "null", "[1]", '"text"', "true"])("treats corrupt entry %s as a miss", async (raw) => {
    await env.UI_CACHE.put("ui:ops", raw);
    const r = await call("/cache/ops");
    expect(r.status).toBe(404);
    expect(r.headers.get("x-cache")).toBe("MISS");
  });

  it("returns 503 without details when KV fails", async () => {
    const broken = { UI_CACHE: { get: async () => { throw new Error("internal detail"); } } } as unknown as Env;
    const r = await worker.fetch(new Request(`${BASE}/cache/overview`), broken);
    expect(r.status).toBe(503);
    expect(r.headers.get("x-cache-authority")).toBe(AUTHORITY);
    expect(await r.text()).not.toContain("internal detail");
  });

  it.each(["/", "/cache", "/cache/", "/cache/overview/", "/cache/secrets", "/cache/ui:ops", "/%E0%A4%A"])(
    "%s is 404", async (path) => {
      const r = await call(path);
      expect(r.status).toBe(404);
      expect(await code(r)).toBe("not_found");
      expect(r.headers.get("x-cache-authority")).toBe(AUTHORITY);
    });
});

describe("read-only lock", () => {
  it.each(paths.flatMap((p) => [...MUTATIONS, "OPTIONS"].map((m) => [m, p] as const)))(
    "%s %s is 405 and leaves KV unchanged", async (method, path) => {
      const key = ROUTES.get(path)!;
      await env.UI_CACHE.put(key, '{"v":1}');
      const r = await call(path, { method, body: method === "OPTIONS" ? undefined : '{"v":2}' });
      expect(r.status).toBe(405);
      expect(r.headers.get("allow")).toBe("GET");
      expect(r.headers.get("x-cache-authority")).toBe(AUTHORITY);
      expect(await code(r)).toBe("read_only");
      expect(await env.UI_CACHE.get(key)).toBe('{"v":1}');
    });

  it("HEAD is 405", async () => {
    expect((await call("/cache/overview", { method: "HEAD" })).status).toBe(405);
  });

  it.each(MUTATIONS)("%s on an unknown path is 405", async (method) => {
    expect((await call("/anything", { method })).status).toBe(405);
  });
});

describe("no auth authority", () => {
  it.each(AUTHORITY_PATHS.flatMap((p) => ["GET", ...MUTATIONS].map((m) => [m, p] as const)))(
    "%s %s is 403", async (method, path) => {
      const r = await call(path, { method });
      expect(r.status).toBe(403);
      expect(r.headers.get("x-cache-authority")).toBe(AUTHORITY);
      expect(await code(r)).toBe("no_authority_use_eac");
    });

  it("never answers an authority path from KV, even if someone seeds one", async () => {
    await env.UI_CACHE.put("ui:permit", '{"allowed":true}');
    const r = await call("/cache/permit");
    expect(r.status).toBe(403);
    expect(await r.text()).not.toContain("allowed");
  });
});
