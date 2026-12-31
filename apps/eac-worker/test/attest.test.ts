// eac-attest-v2 signing: every 200 answer is signed, a missing key or bad attest headers never get an answer.
import { SELF, env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { ANSWER_TTL_MS, decisionOf } from "../src/attest";

const NONCE = "ab".repeat(16);
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha = async (s: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

function call(path: string, body: unknown, headers: Record<string, string> = {}) {
  const token = path === "/sync" ? env.EAC_SYNC_TOKEN : env.EAC_REVALIDATE_TOKEN;
  return new Request(`https://eac.test${path}`, { method: "POST", body: JSON.stringify(body), headers: {
    "content-type": "application/json", authorization: `Bearer ${token}`, "x-eac-nonce": NONCE, "x-eac-tenant": "tenant-a",
    ...headers } });
}

async function expected(path: string, sent: string, raw: string, h: Headers, key: string) {
  const msg = ["eac-attest-v2", h.get("x-eac-kid"), path, NONCE, "tenant-a", h.get("x-eac-issued-at"), h.get("x-eac-expires-at"),
    decisionOf(path, JSON.parse(raw)), await sha(sent), await sha(raw)].join("\n");
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(msg)));
}

describe("eac-attest-v2", () => {
  it("signs a revalidate answer and a sync ack over the canonical fields", async () => {
    const sync = { watermark_ms: Date.now(), suppression_version: 0 };
    const s = await SELF.fetch(call("/sync", sync));
    const sRaw = await s.text();
    expect(s.status).toBe(200);
    expect(s.headers.get("x-eac-signature")).toBe(await expected("/sync", JSON.stringify(sync), sRaw, s.headers, env.EAC_ATTEST_KEY!));
    const req = { job_id: "j1", prospect_key: "p1", contact_hmac: "h", fencing_token: 1, suppression_version: 0 };
    const r = await SELF.fetch(call("/revalidate", req));
    const raw = await r.text();
    expect(["ALLOW", "HOLD", "DENY"]).toContain(JSON.parse(raw).verdict);
    expect(r.headers.get("x-eac-kid")).toBe("k1");
    expect(Number(r.headers.get("x-eac-expires-at")) - Number(r.headers.get("x-eac-issued-at"))).toBe(ANSWER_TTL_MS);
    const sig = await expected("/revalidate", JSON.stringify(req), raw, r.headers, env.EAC_ATTEST_KEY!);
    expect(r.headers.get("x-eac-signature")).toBe(sig);
    expect(sig).not.toBe(await expected("/revalidate", JSON.stringify(req), raw, r.headers, "wrong-key-0123456789abcdef0123456789"));
  });

  it("answers 503, never unsigned, when the key is missing, empty, short or the kid is bad", async () => {
    for (const over of [{ EAC_ATTEST_KEY: undefined }, { EAC_ATTEST_KEY: "" }, { EAC_ATTEST_KEY: "short" },
      { EAC_ATTEST_KEY: " " + "k".repeat(40) }, { EAC_ATTEST_KID: "bad kid!" }]) {
      const res = await worker.fetch(call("/revalidate", { job_id: "j1" }), { ...env, ...over });
      expect(res.status).toBe(503);
      expect(res.headers.get("x-eac-signature")).toBeNull();
    }
  });

  it("refuses a missing or malformed nonce or tenant before any work", async () => {
    for (const h of <Record<string, string>[]>[{ "x-eac-nonce": "" }, { "x-eac-nonce": "XYZ" }, { "x-eac-nonce": "0".repeat(31) },
      { "x-eac-tenant": "" }, { "x-eac-tenant": "Bad Tenant" }]) {
      const res = await SELF.fetch(call("/revalidate", { job_id: "j1" }, h));
      expect(res.status).toBe(400);
    }
  });
});
