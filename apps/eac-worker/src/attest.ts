// eac-attest-v2: signs every 200 answer so core_os/eac.py can trust it (see core_os/eac_attest.py).
// Signed text, joined by "\n": eac-attest-v2, kid, path, nonce, tenant_id, issued_at_ms, expires_at_ms, decision,
// sha256(request body) hex, sha256(raw answer) hex. Missing or weak key = the Worker answers 503 (fail closed).
export const ANSWER_TTL_MS = 30_000;
const NONCE = /^[0-9a-f]{32}$/;
const KID = /^[A-Za-z0-9_-]{1,32}$/;
const TENANT = /^[a-z0-9][a-z0-9_-]{1,62}$/;
export const MIN_KEY_LEN = 32;

export interface AttestEnv {
  EAC_ATTEST_KEY?: string;
  EAC_ATTEST_KID?: string;
}

export type AttestInput = { nonce: string; tenant: string } | { error: string };

const hex = (b: ArrayBuffer): string => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

export function attestReady(env: AttestEnv): boolean {
  const key = env.EAC_ATTEST_KEY ?? "";
  return key.length >= MIN_KEY_LEN && key.trim() === key && KID.test(env.EAC_ATTEST_KID ?? "k1");
}

export function readAttestInput(request: Request): AttestInput {
  const nonce = request.headers.get("x-eac-nonce") ?? "";
  const tenant = request.headers.get("x-eac-tenant") ?? "";
  if (!NONCE.test(nonce) || !TENANT.test(tenant)) return { error: "bad_attest_request" };
  return { nonce, tenant };
}

export function decisionOf(path: string, body: unknown): string {
  const o = (body ?? {}) as Record<string, unknown>;
  if (path === "/sync") return o.ok === true ? "SYNC_OK" : "SYNC_FAIL";
  return typeof o.verdict === "string" && /^[A-Z]+$/.test(o.verdict) ? o.verdict : "NONE";
}

export async function signAnswer(env: AttestEnv, path: string, input: { nonce: string; tenant: string },
                                 sent: ArrayBuffer, body: unknown, nowMs: number): Promise<Response> {
  const raw = new TextEncoder().encode(JSON.stringify(body));
  const kid = env.EAC_ATTEST_KID ?? "k1";
  const issued = Math.floor(nowMs);
  const expires = issued + ANSWER_TTL_MS;
  const msg = ["eac-attest-v2", kid, path, input.nonce, input.tenant, String(issued), String(expires),
    decisionOf(path, body), hex(await crypto.subtle.digest("SHA-256", sent)), hex(await crypto.subtle.digest("SHA-256", raw))].join("\n");
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(env.EAC_ATTEST_KEY ?? ""), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = hex(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
  return new Response(raw, { status: 200, headers: { "content-type": "application/json", "x-eac-kid": kid,
    "x-eac-issued-at": String(issued), "x-eac-expires-at": String(expires), "x-eac-signature": signature } });
}
