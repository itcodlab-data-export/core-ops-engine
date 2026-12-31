// Namespace id check (worker and deploy) and the live deploy config check (scripts/render-deploy-config.mjs).
// No imports: Node loads this file directly.

export type ConfigProblem = "kv_namespace_id_missing" | "kv_namespace_id_invalid" | "kv_binding_missing";

/** A Cloudflare namespace id is 32 lower-case hex digits. One repeated digit is a filler value, not an id. */
export function namespaceIdProblem(id: unknown): ConfigProblem | null {
  if (id === undefined || id === null || id === "") return "kv_namespace_id_missing";
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id) || /^(.)\1+$/.test(id)) return "kv_namespace_id_invalid";
  return null;
}

export const PLACEHOLDER = "__KV_NAMESPACE_ID__";

// Anything not listed (routes, triggers, env overrides, service or DO bindings...) is refused.
const ALLOWED_KEYS = new Set([
  "$schema", "name", "main", "compatibility_date", "workers_dev", "preview_urls", "vars", "kv_namespaces",
]);

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

/** Returns every reason the config must not be deployed. Empty = safe. */
export function deployProblems(config: unknown): string[] {
  if (!isObject(config)) return ["config is not an object"];
  const problems = Object.keys(config).filter((k) => !ALLOWED_KEYS.has(k)).map((k) => `key not allowed: ${k}`);
  if (config.workers_dev !== false) problems.push("workers_dev must be false");
  if (config.preview_urls !== false) problems.push("preview_urls must be false");
  if (typeof config.main !== "string" || !/(^|\/)src\/hardened\.ts$/.test(config.main)) {
    problems.push("main must be src/hardened.ts");
  }
  const kv = config.kv_namespaces;
  const binding = Array.isArray(kv) && kv.length === 1 && isObject(kv[0]) ? kv[0] : null;
  if (!binding || binding.binding !== "UI_CACHE") problems.push("exactly one KV binding, UI_CACHE, is required");
  const vars = isObject(config.vars) ? config.vars : {};
  if (Object.keys(vars).join() !== "KV_NAMESPACE_ID") problems.push("vars must hold KV_NAMESPACE_ID only");
  const idProblem = namespaceIdProblem(vars.KV_NAMESPACE_ID);
  if (idProblem) problems.push(idProblem);
  if (binding && binding.id !== vars.KV_NAMESPACE_ID) problems.push("KV binding id differs from KV_NAMESPACE_ID");
  if (binding && Object.keys(binding).some((k) => k !== "binding" && k !== "id")) {
    problems.push("KV binding may only have binding and id");
  }
  return problems;
}

/** Fills the namespace id into the template. Throws unless the result is safe to deploy. */
export function renderDeployConfig(template: string, namespaceId: string | undefined): Json {
  const config: unknown = JSON.parse(template.replaceAll(PLACEHOLDER, () => JSON.stringify(namespaceId ?? "").slice(1, -1)));
  const problems = deployProblems(config);
  if (problems.length) throw new Error(`not_configured: ${problems.join("; ")}`);
  return config as Json;
}
