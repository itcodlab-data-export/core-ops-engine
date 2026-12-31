import { describe, expect, it, vi } from "vitest";
import template from "../wrangler.hardened.json";
import { PLACEHOLDER, deployProblems, namespaceIdProblem, renderDeployConfig } from "../src/deploy-config";
import { INTERNAL_HOST, configProblem, isInternalRequest } from "../src/guard";
import hardened from "../src/hardened";
import { ROUTES } from "../src/index";

const ID = "0123456789abcdef".repeat(2); // synthetic
const INSIDE = "https://" + INTERNAL_HOST;
const PATHS = [...ROUTES.keys()];
const MUTATIONS = ["POST", "PUT", "PATCH", "DELETE"];
const PROTECTED = ["/revalidate", "/permit", "/suppression", "/kill-switch", "/sync", "/cache/permit", "/%72evalidate"];
const PUBLIC_ORIGINS = [
  "https://cache.example", "https://core-ops-kv-cache.account.workers.test", "http://localhost:8787", "http://127.0.0.1",
  `https://${INTERNAL_HOST}.example`, "https://" + "x." + INTERNAL_HOST, `https://${INTERNAL_HOST}.`,
  `https://${INTERNAL_HOST}@cache.example`,
];

function setup(value: string | null = '{"v":1}', id: string | undefined = ID) {
  const get = vi.fn(async () => value);
  const kv = { get } as unknown as KVNamespace;
  return { get, env: { UI_CACHE: kv, KV_NAMESPACE_ID: id } };
}
const send = (url: string, env: object, method = "GET") => hardened.fetch(new Request(url, { method }), env);
const body = async (r: Response) => (await r.json()) as Record<string, unknown>;

describe("internal and configured", () => {
  it.each([...ROUTES])("GET %s reads %s once", async (path, key) => {
    const { env, get } = setup();
    const r = await send(INSIDE + path, env);
    expect(r.status).toBe(200);
    expect(await body(r)).toEqual({ v: 1 });
    expect(r.headers.get("x-cache-authority")).toBe("READ_ONLY_NO_AUTH");
    expect(get).toHaveBeenCalledOnce();
    expect(get).toHaveBeenCalledWith(key, expect.anything());
  });

  it("keeps a miss a miss", async () => {
    const r = await send(`${INSIDE}/cache/ops`, setup(null).env);
    expect([r.status, r.headers.get("x-cache")]).toEqual([404, "MISS"]);
  });
});

// Every combination of caller and configuration: the refusal never changes and KV is never read.
const SITUATIONS = [
  ["internal, configured", INSIDE, ID], ["internal, no id", INSIDE, ""],
  ["public, configured", PUBLIC_ORIGINS[0]!, ID], ["public, no id", PUBLIC_ORIGINS[0]!, ""],
] as const;

describe.each(SITUATIONS)("403 / 405 invariants: %s", (_name, origin, id) => {
  it.each(PROTECTED.flatMap((p) => ["GET", ...MUTATIONS].map((m) => [m, p] as const)))("%s %s is 403", async (m, p) => {
    const { env, get } = setup('{"allowed":true}', id);
    const r = await send(origin + p, env, m);
    expect(r.status).toBe(403);
    expect(await body(r)).toEqual({ error: "no_authority_use_eac" });
    expect(get).not.toHaveBeenCalled();
  });

  it.each(PATHS.flatMap((p) => [...MUTATIONS, "OPTIONS", "HEAD"].map((m) => [m, p] as const)))(
    "%s %s is 405", async (m, p) => {
      const { env, get } = setup("{}", id);
      const r = await send(origin + p, env, m);
      expect(r.status).toBe(405);
      expect(r.headers.get("allow")).toBe("GET");
      expect(get).not.toHaveBeenCalled();
    });
});

describe("internal-only transport", () => {
  it.each(PUBLIC_ORIGINS)("%s is refused without a KV read", async (origin) => {
    const { env, get } = setup();
    const r = await send(`${origin}/cache/overview`, env);
    expect(r.status).toBe(403);
    expect(await body(r)).toEqual({ error: "internal_only" });
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(get).not.toHaveBeenCalled();
  });

  it("ignores headers that claim to be internal", async () => {
    const headers = { host: INTERNAL_HOST, "x-forwarded-host": INTERNAL_HOST };
    const r = await hardened.fetch(new Request("https://cache.example/cache/ops", { headers }), setup().env);
    expect(r.status).toBe(403);
  });

  it("host check is exact, port and case aside", () => {
    expect(isInternalRequest("https://" + INTERNAL_HOST.toUpperCase() + ":8443/x")).toBe(true);
    expect(isInternalRequest("https://example.com/kv-cache.internal")).toBe(false);
  });
});

const BAD_IDS: [unknown, string][] = [
  [undefined, "missing"], [null, "missing"], ["", "missing"],
  [PLACEHOLDER, "invalid"], ["REPLACE_WITH_KV_NAMESPACE_ID", "invalid"], ["0".repeat(32), "invalid"],
  [ID.slice(1), "invalid"], [`${ID}0`, "invalid"], [ID.toUpperCase(), "invalid"], [` ${ID}`, "invalid"],
  [`${ID}\n`, "invalid"], [42, "invalid"],
];

describe("not_configured guard", () => {
  it.each(BAD_IDS)("namespace id %j is %s", async (id, kind) => {
    expect(namespaceIdProblem(id)).toBe(`kv_namespace_id_${kind}`);
    const { get, env } = setup();
    const r = await send(`${INSIDE}/cache/overview`, { ...env, KV_NAMESPACE_ID: id });
    expect(r.status).toBe(503);
    expect(await body(r)).toEqual({ error: "not_configured", reason: `kv_namespace_id_${kind}` });
    expect(get).not.toHaveBeenCalled();
  });

  it.each([undefined, null, {}, { get: "text" }])("binding %j is refused", async (binding) => {
    const r = await send(`${INSIDE}/cache/overview`, { UI_CACHE: binding, KV_NAMESPACE_ID: ID });
    expect(r.status).toBe(503);
    expect(await body(r)).toEqual({ error: "not_configured", reason: "kv_binding_missing" });
  });

  it("accepts a real-looking id with a binding", () => {
    expect(configProblem(setup().env)).toBeNull();
  });
});

describe("live deploy config", () => {
  const text = JSON.stringify(template);
  const good = () => renderDeployConfig(text, ID) as Record<string, any>;

  it("renders the id into both places and passes its own check", () => {
    expect(good().vars.KV_NAMESPACE_ID).toBe(ID);
    expect(good().kv_namespaces).toEqual([{ binding: "UI_CACHE", id: ID }]);
    expect(deployProblems(good())).toEqual([]);
  });

  it("the committed template itself is not deployable", () => {
    expect(deployProblems(template)).toContain("kv_namespace_id_invalid");
  });

  it.each([undefined, "", "abc", PLACEHOLDER, "0".repeat(32), '","workers_dev":true,"x":"'])(
    "refuses to render with id %j", (id) => {
      expect(() => renderDeployConfig(text, id)).toThrow(/^not_configured/);
    });

  it.each<[string, (c: Record<string, any>) => void]>([
    ["workers_dev must", (c) => { c.workers_dev = true; }],
    ["workers_dev must", (c) => { delete c.workers_dev; }],
    ["preview_urls must", (c) => { c.preview_urls = true; }],
    ["preview_urls must", (c) => { delete c.preview_urls; }],
    ["not allowed: routes", (c) => { c.routes = ["cache.example/*"]; }],
    ["not allowed: route", (c) => { c.route = "cache.example/*"; }],
    ["not allowed: env", (c) => { c.env = { live: { workers_dev: true } }; }],
    ["not allowed: durable_objects", (c) => { c.durable_objects = {}; }],
    ["main must", (c) => { c.main = "src/index.ts"; }],
    ["exactly one KV", (c) => { c.kv_namespaces = []; }],
    ["exactly one KV", (c) => { c.kv_namespaces.push({ binding: "AUTH", id: ID }); }],
    ["exactly one KV", (c) => { c.kv_namespaces[0].binding = "AUTH"; }],
    ["may only have", (c) => { c.kv_namespaces[0].preview_id = ID; }],
    ["differs", (c) => { c.kv_namespaces[0].id = "f0".repeat(16); }],
    ["vars must", (c) => { c.vars.TOKEN = "x"; }],
    ["vars must", (c) => { delete c.vars; }],
  ])("reports: %s", (message, change) => {
    const config = good();
    change(config);
    expect(deployProblems(config).join("\n")).toContain(message);
  });

  it.each([null, [], "x", 1])("rejects %j", (value) => {
    expect(deployProblems(value)).toEqual(["config is not an object"]);
  });
});
