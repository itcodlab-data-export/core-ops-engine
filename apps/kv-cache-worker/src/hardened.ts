// Deploy entrypoint: the read-only cache worker behind the internal-only and configuration guards.
// Order: authority path 403 -> non-GET 405 -> not internal 403 -> not configured 503 -> cache read.
import worker, { AUTHORITY, isAuthorityPath, type Env } from "./index";
import { type HardenedEnv, configProblem, isInternalRequest } from "./guard";

function refuse(status: number, body: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-cache-authority": AUTHORITY,
    },
  });
}

export default {
  async fetch(request: Request, env: HardenedEnv): Promise<Response> {
    const refusedByBase = isAuthorityPath(new URL(request.url).pathname) || request.method !== "GET";
    if (!refusedByBase) {
      if (!isInternalRequest(request.url)) return refuse(403, { error: "internal_only" });
      const problem = configProblem(env);
      if (problem) return refuse(503, { error: "not_configured", reason: problem });
    }
    return worker.fetch(request, env as Env); // for refusedByBase this answers 403 / 405 without touching KV
  },
} satisfies ExportedHandler<HardenedEnv>;
