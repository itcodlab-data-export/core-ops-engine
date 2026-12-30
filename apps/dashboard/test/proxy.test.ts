// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { forward, signIn, signOut } from "@/lib/proxy";
import { TOKEN } from "./mock-api.mjs";

const HOST = "dash.test";
const upstream = vi.fn<(url: string, init: RequestInit) => Promise<Response>>();
const req = (method: string, path: string, headers: Record<string, string> = {}, body?: string) =>
  new Request(`http://${HOST}${path}`, { method, body, headers: { host: HOST, origin: `http://${HOST}`, ...headers } });
const code = async (r: Response) => [r.status, ((await r.json()) as any).error.code];
const C = "/api/v1/control";

beforeEach(() => {
  vi.stubEnv("NEXT_PUBLIC_CONTROL_API_URL", "https://api.test/");
  upstream.mockReset().mockImplementation(async () => Response.json({ ok: 1 }));
  vi.stubGlobal("fetch", upstream);
});
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

describe("forward", () => {
  it("adds the bearer token and passes the answer through", async () => {
    upstream.mockResolvedValue(Response.json({ error: { code: "CONFLICT" } }, { status: 409, headers: { "Set-Cookie": "x=1" } }));
    const res = await forward(req("POST", `${C}/reconciliation/job-1/resolve`, {}, "{}"), TOKEN);
    const [url, init] = upstream.mock.calls[0]!;
    expect(url).toBe(`https://api.test${C}/reconciliation/job-1/resolve`);
    expect(init).toMatchObject({ method: "POST", body: "{}", redirect: "manual", headers: { Authorization: `Bearer ${TOKEN}` } });
    expect(res.status).toBe(409);
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(res.headers.get("cache-control")).toBe("no-store");
  });
  it.each([["GET", "/healthz"], ["GET", "/kill-switch"], ["POST", "/overview"], ["POST", "/channels/a%2F..%2Fb/pause"], ["POST", "/channels/..%2F..%2Fx/pause"], ["GET", "/overview/%zz"]])(
    "never passes on %s %s", async (method, path) => {
      expect((await forward(req(method, C + path, {}, method === "POST" ? "{}" : undefined), TOKEN)).status).toBe(404);
      expect(upstream).not.toHaveBeenCalled();
    });
  it("refuses writes from another site or without an origin", async () => {
    for (const origin of ["https://evil.test", "null", `http://${HOST}.evil.test`]) expect(await code(await forward(req("POST", `${C}/kill-switch`, { origin }, "{}"), TOKEN))).toEqual([403, "CROSS_ORIGIN"]);
    const bare = new Request(`http://${HOST}${C}/kill-switch`, { method: "POST", body: "{}", headers: { host: HOST } });
    expect((await forward(bare, TOKEN)).status).toBe(403);
    expect(upstream).not.toHaveBeenCalled();
  });
  it("needs a session", async () => {
    for (const t of [undefined, "", "short", `${TOKEN}\r\nX: 1`]) expect(await code(await forward(req("GET", `${C}/overview`), t))).toEqual([401, "UNAUTHENTICATED"]);
    expect(upstream).not.toHaveBeenCalled();
  });
  it("reports a missing address, a dead API, a timeout and a redirect", async () => {
    const get = () => forward(req("GET", `${C}/overview`), TOKEN).then(code);
    upstream.mockRejectedValueOnce(new TypeError("refused"));
    expect(await get()).toEqual([502, "UPSTREAM_UNREACHABLE"]);
    upstream.mockRejectedValueOnce(new DOMException("t", "TimeoutError"));
    expect(await get()).toEqual([504, "UPSTREAM_TIMEOUT"]);
    upstream.mockResolvedValueOnce(new Response(null, { status: 302, headers: { Location: "https://evil.test" } }));
    expect(await get()).toEqual([502, "UPSTREAM_REDIRECTED"]);
    vi.stubEnv("NEXT_PUBLIC_CONTROL_API_URL", "");
    expect(await get()).toEqual([503, "API_URL_NOT_SET"]);
  });
  it("limits the body size", async () => {
    expect((await forward(req("POST", `${C}/kill-switch`, {}, "x".repeat(16_385)), TOKEN)).status).toBe(413);
  });
});

describe("session", () => {
  const login = (token: unknown, headers = {}) => signIn(req("POST", "/session", headers, JSON.stringify({ token })));
  it("stores an accepted token in a cookie that scripts cannot read", async () => {
    const res = await login(TOKEN, { "x-forwarded-proto": "https" });
    expect(res.status).toBe(204);
    for (const part of ["HttpOnly", "SameSite=Strict", "Secure", "Max-Age=28800"]) expect(res.headers.get("set-cookie")).toContain(part);
  });
  it("accepts a valid token while the overview service is not connected", async () => {
    upstream.mockResolvedValue(Response.json({ error: { code: "SERVICE_NOT_CONFIGURED" } }, { status: 503 }));
    expect((await login(TOKEN)).status).toBe(204);
  });
  it.each([[401, "UNAUTHENTICATED"], [403, "AUTH_NOT_CONFIGURED"]])("sets no cookie on %i", async (status, c) => {
    upstream.mockResolvedValue(Response.json({ error: { code: c } }, { status }));
    const res = await login(TOKEN);
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(await code(res)).toEqual([status, c]);
  });
  it("sets no cookie when the API is down, the token is malformed or the site is foreign", async () => {
    expect((await login("short")).status).toBe(401);
    expect((await login(TOKEN, { origin: "https://evil.test" })).status).toBe(403);
    upstream.mockRejectedValue(new TypeError("refused"));
    const res = await login(TOKEN);
    expect([res.status, res.headers.get("set-cookie")]).toEqual([502, null]);
  });
  it("clears the cookie on sign-out", () => expect(signOut(req("DELETE", "/session")).headers.get("set-cookie")).toContain("Max-Age=0"));
});
