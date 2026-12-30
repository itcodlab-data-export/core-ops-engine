/**
 * Server-side bridge to NEXT_PUBLIC_CONTROL_API_URL. The API wants a bearer token and sets no CORS, so
 * the browser talks to this app and the operator's token travels in an HttpOnly cookie that page scripts
 * cannot read. The server holds no token of its own: without a signed-in operator nothing passes.
 */
export const PREFIX = "/api/v1/control";
export const COOKIE = "control_session";
export const SESSION_HOURS = 8;
const TIMEOUT_MS = 12_000;
const MAX_BODY = 16_384;

const REF = "[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}";
const ALLOWED: ReadonlyArray<readonly [string, RegExp]> = [
  ["GET", /^\/(?:overview|gates|reconciliation|approvals|channels|ops)$/],
  // the seven read-only feeds of the live control bridge (core_os/control_bridge/extended_router.py)
  ["GET", /^\/extended\/(?:status|channel-validation|strikes|gate-matrix|rate-limits|watchdog|suppression)$/],
  ["POST", /^\/(?:kill-switch|onboarding\/start)$/],
  ["POST", new RegExp(`^/(?:channels/${REF}/pause|reconciliation/${REF}/resolve|approvals/${REF}/action)$`)],
];

export const fail = (status: number, code: string): Response =>
  Response.json({ error: { code, fields: [] } }, { status, headers: { "Cache-Control": "no-store" } });

/** Browsers always send Origin on a write. It must be this app's own host. */
export function sameOrigin(req: Request): boolean {
  const origin = req.headers.get("origin");
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host");
  try {
    return origin !== null && host !== null && new URL(origin).host === host;
  } catch {
    return false;
  }
}

export const isHttps = (req: Request): boolean =>
  (req.headers.get("x-forwarded-proto") ?? new URL(req.url).protocol.replace(":", "")) === "https";

/** Visible ASCII only, so the value cannot break out of the header or the cookie. */
export const tokenOk = (v: unknown): v is string => typeof v === "string" && /^[\x21-\x7e]{32,512}$/.test(v);

export async function upstream(method: string, path: string, token: string, body?: string): Promise<Response> {
  const base = (process.env.NEXT_PUBLIC_CONTROL_API_URL ?? "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\//.test(base)) return fail(503, "API_URL_NOT_SET");
  try {
    const res = await fetch(`${base}${PREFIX}${path}`, {
      method,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { Accept: "application/json", Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    });
    if (res.status < 200 || (res.status >= 300 && res.status < 400)) return fail(502, "UPSTREAM_REDIRECTED");
    return new Response(await res.text(), { status: res.status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  } catch (err) {
    return err instanceof DOMException && err.name === "TimeoutError" ? fail(504, "UPSTREAM_TIMEOUT") : fail(502, "UPSTREAM_UNREACHABLE");
  }
}

export async function forward(req: Request, token: string | undefined): Promise<Response> {
  let path: string;
  try {
    path = decodeURIComponent(new URL(req.url).pathname).slice(PREFIX.length);
  } catch {
    return fail(404, "NOT_FOUND");
  }
  if (!ALLOWED.some(([method, shape]) => method === req.method && shape.test(path))) return fail(404, "NOT_FOUND");
  if (req.method !== "GET" && !sameOrigin(req)) return fail(403, "CROSS_ORIGIN");
  if (!tokenOk(token)) return fail(401, "UNAUTHENTICATED");
  if (req.method === "GET") return upstream("GET", path, token);
  const body = await req.text();
  return body.length > MAX_BODY ? fail(413, "BODY_TOO_LARGE") : upstream("POST", path, token, body);
}

/** Checks a token against the API. Any answer other than 401 or 403 means the token was accepted. */
export async function signIn(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return fail(403, "CROSS_ORIGIN");
  const body = (await req.json().catch(() => null)) as { token?: unknown } | null;
  if (!tokenOk(body?.token)) return fail(401, "UNAUTHENTICATED");
  const probe = await upstream("GET", "/overview", body.token);
  const code = ((await probe.clone().json().catch(() => null)) as { error?: { code?: string } } | null)?.error?.code ?? "";
  if (probe.status === 401 || probe.status === 403 || code === "API_URL_NOT_SET" || code.startsWith("UPSTREAM_")) return probe;
  return sessionResponse(req, encodeURIComponent(body.token), SESSION_HOURS * 3600);
}

export const signOut = (req: Request): Response => (sameOrigin(req) ? sessionResponse(req, "", 0) : fail(403, "CROSS_ORIGIN"));

const sessionResponse = (req: Request, value: string, maxAge: number): Response =>
  new Response(null, {
    status: 204,
    headers: {
      "Set-Cookie": `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${isHttps(req) ? "; Secure" : ""}`,
      "Cache-Control": "no-store",
    },
  });
