// Read-only UI cache over Workers KV (KV Demotion Lock).
// KV is eventually consistent, so nothing served here may authorize, suppress or stop anything.
// The Env type exposes only `get`: a write to KV from this worker does not type-check.

export interface Env {
  UI_CACHE: Pick<KVNamespace, "get">;
}

export const AUTHORITY = "READ_ONLY_NO_AUTH";
export const BROWSER_TTL_S = 30;
export const KV_EDGE_TTL_S = 60; // lowest cacheTtl accepted by every KV runtime

/** Public path -> KV key. The writer (not this worker) sets expirationTtl on these keys. */
export const ROUTES: ReadonlyMap<string, string> = new Map([
  ["/cache/overview", "ui:overview"],
  ["/cache/gates", "ui:gates"],
  ["/cache/ops", "ui:ops"],
]);

const AUTHORITY_SEGMENT = /^(revalidate|permit|suppress|kill[-_]?switch|sync$)/;

/** True for any path that belongs to the EAC, whatever its case, encoding or position. */
export function isAuthorityPath(pathname: string): boolean {
  let path = pathname;
  try {
    path = decodeURIComponent(pathname);
  } catch {
    // Malformed escapes: keep the raw path. It can never equal a cache route, so it ends as 404 at best.
  }
  return path.toLowerCase().split(/[/\\]/).some((segment) => AUTHORITY_SEGMENT.test(segment.trim()));
}

function reply(status: number, body: string, extra: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-cache-authority": AUTHORITY,
      ...extra,
    },
  });
}

const error = (status: number, code: string, extra?: Record<string, string>): Response =>
  reply(status, JSON.stringify({ error: code }), extra);

function isJsonObject(text: string): boolean {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value);
  } catch {
    return false;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);
    // Authority paths are checked before the method, so POST /revalidate is 403 as well.
    if (isAuthorityPath(pathname)) return error(403, "no_authority_use_eac");
    if (request.method !== "GET") return error(405, "read_only", { allow: "GET" });

    const key = ROUTES.get(pathname);
    if (key === undefined) return error(404, "not_found");

    let value: string | null;
    try {
      value = await env.UI_CACHE.get(key, { type: "text", cacheTtl: KV_EDGE_TTL_S });
    } catch {
      return error(503, "cache_unavailable");
    }
    // A corrupt entry is a miss: the UI then reads the authoritative API instead.
    if (value === null || !isJsonObject(value)) return error(404, "cache_miss", { "x-cache": "MISS" });
    return reply(200, value, { "x-cache": "HIT", "cache-control": `private, max-age=${BROWSER_TTL_S}` });
  },
} satisfies ExportedHandler<Env>;
