// Fail-closed checks that run before any KV read. Pure functions, no I/O.
import { type ConfigProblem, namespaceIdProblem } from "./deploy-config";
import type { Env } from "./index";

/** Host the dashboard backend must use over the service binding. A public request always carries a real
 *  Cloudflare-routed host, and `.internal` can never be one, so this cannot be reached from the internet. */
export const INTERNAL_HOST = "kv-cache.internal";

export interface HardenedEnv {
  UI_CACHE?: Env["UI_CACHE"];
  KV_NAMESPACE_ID?: string;
}

export function configProblem(env: HardenedEnv): ConfigProblem | null {
  const id = namespaceIdProblem(env.KV_NAMESPACE_ID);
  if (id) return id;
  return typeof env.UI_CACHE?.get === "function" ? null : "kv_binding_missing";
}

export function isInternalRequest(url: string): boolean {
  return new URL(url).hostname === INTERNAL_HOST;
}
