// EAC Worker + SQLite-backed Durable Object (Workers Free plan).
// One global DO instance: single-threaded, strongly consistent T-1s permit checks.
// Fail closed: missing secrets or attest key -> 503, bad auth -> 401, any error -> non-200 (caller HOLDs).
// Every 200 answer is signed (src/attest.ts, eac-attest-v2).
import { DurableObject } from "cloudflare:workers";
import {
  type Answer,
  type Lock,
  type StateView,
  DEFAULT_MAX_LAG_MS,
  decide,
  validateSync,
} from "./logic";
import { type AttestEnv, attestReady, readAttestInput, signAnswer } from "./attest";

export interface Env extends AttestEnv {
  EAC: DurableObjectNamespace<ExecutionAuthCoordinator>;
  EAC_SYNC_TOKEN?: string;
  EAC_REVALIDATE_TOKEN?: string;
  MAX_LAG_MS?: string;
}

export class ExecutionAuthCoordinator extends DurableObject<Env> implements StateView {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS suppressed (contact_hmac TEXT PRIMARY KEY)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS locks (
      prospect_key TEXT PRIMARY KEY, job_id TEXT NOT NULL,
      fencing_token INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL)`);
  }

  private meta(k: string): string | null {
    const rows = this.sql.exec<{ v: string }>(`SELECT v FROM meta WHERE k = ?`, k).toArray();
    return rows.length ? rows[0]!.v : null;
  }

  private setMeta(k: string, v: string): void {
    this.sql.exec(`INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v);
  }

  killSwitch(): boolean {
    return this.meta("kill_switch") === "1";
  }

  watermarkMs(): number | null {
    const v = this.meta("neon_sync_watermark_ts");
    return v === null ? null : Number(v);
  }

  suppressionVersion(): number {
    return Number(this.meta("suppression_version") ?? "0");
  }

  isSuppressed(contactHmac: string): boolean {
    return this.sql.exec(`SELECT 1 FROM suppressed WHERE contact_hmac = ?`, contactHmac).toArray().length > 0;
  }

  lock(prospectKey: string): Lock | null {
    const rows = this.sql
      .exec<{ job_id: string; fencing_token: number; expires_at_ms: number }>(
        `SELECT job_id, fencing_token, expires_at_ms FROM locks WHERE prospect_key = ?`, prospectKey)
      .toArray();
    if (!rows.length) return null;
    const r = rows[0]!;
    return { job_id: r.job_id, fencing_token: r.fencing_token, expires_at_ms: r.expires_at_ms };
  }

  decideAt(req: unknown, nowMs: number, maxLagMs: number): Answer {
    return decide(this, req, nowMs, maxLagMs);
  }

  revalidate(req: unknown, maxLagMs: number): Answer {
    return this.decideAt(req, Date.now(), maxLagMs);
  }

  sync(raw: unknown): { ok: true; suppression_version: number; watermark_ms: number | null } {
    const p = validateSync(raw);
    this.ctx.storage.transactionSync(() => {
      for (const h of p.suppress ?? []) {
        this.sql.exec(`INSERT INTO suppressed (contact_hmac) VALUES (?) ON CONFLICT DO NOTHING`, h);
      }
      for (const l of p.locks_upsert ?? []) {
        const cur = this.lock(l.prospect_key);
        if (cur && cur.job_id === l.job_id && cur.fencing_token > l.fencing_token) continue; // never backwards
        this.sql.exec(
          `INSERT INTO locks (prospect_key, job_id, fencing_token, expires_at_ms) VALUES (?, ?, ?, ?)
           ON CONFLICT(prospect_key) DO UPDATE SET job_id = excluded.job_id,
             fencing_token = excluded.fencing_token, expires_at_ms = excluded.expires_at_ms`,
          l.prospect_key, l.job_id, l.fencing_token, l.expires_at_ms,
        );
      }
      for (const r of p.locks_release ?? []) {
        this.sql.exec(`DELETE FROM locks WHERE prospect_key = ? AND job_id = ?`, r.prospect_key, r.job_id);
      }
      // Ordered by its own version: an older push that arrives late changes nothing (see apply_sync in core_os/eac.py).
      const next = p.kill_switch_version ?? 0;
      const known = Number(this.meta("kill_switch_version") ?? "0");
      if (typeof p.kill_switch === "boolean" && (next >= known || (p.kill_switch && next === 0))) {
        this.setMeta("kill_switch", p.kill_switch ? "1" : "0");
        this.setMeta("kill_switch_version", String(Math.max(known, next)));
      }
      this.setMeta("suppression_version", String(Math.max(this.suppressionVersion(), p.suppression_version)));
      const wm = this.watermarkMs();
      this.setMeta("neon_sync_watermark_ts", String(wm === null ? p.watermark_ms : Math.max(wm, p.watermark_ms)));
    });
    return { ok: true, suppression_version: this.suppressionVersion(), watermark_ms: this.watermarkMs() };
  }
}

const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

function sameSecret(given: string, expected: string): boolean {
  const enc = new TextEncoder();
  const a = enc.encode(given);
  const b = enc.encode(expected);
  if (a.byteLength !== b.byteLength) return false;
  return crypto.subtle.timingSafeEqual(a, b);
}

function authorized(request: Request, expected: string): boolean {
  const header = request.headers.get("authorization") ?? "";
  if (!header.startsWith("Bearer ")) return false;
  return sameSecret(header.slice(7), expected);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const route = url.pathname;
    if (route !== "/sync" && route !== "/revalidate") return json(404, { error: "not_found" });
    if (request.method !== "POST") return json(405, { error: "method_not_allowed" });
    const expected = route === "/sync" ? env.EAC_SYNC_TOKEN : env.EAC_REVALIDATE_TOKEN;
    if (!expected || expected.length < 16) return json(503, { error: "not_configured" });
    if (!authorized(request, expected)) return json(401, { error: "unauthorized" });
    if (!attestReady(env)) return json(503, { error: "not_configured" }); // never answer unsigned
    const input = readAttestInput(request);
    if ("error" in input) return json(400, { error: input.error });
    const sent = await request.arrayBuffer();
    let body: unknown;
    try {
      body = JSON.parse(new TextDecoder().decode(sent));
    } catch {
      return json(400, { error: "bad_json" });
    }
    const stub = env.EAC.get(env.EAC.idFromName("global"));
    try {
      if (route === "/sync") return await signAnswer(env, route, input, sent, await stub.sync(body), Date.now());
      const lag = Number(env.MAX_LAG_MS ?? DEFAULT_MAX_LAG_MS);
      const answer = await stub.revalidate(body, Number.isFinite(lag) && lag > 0 ? lag : DEFAULT_MAX_LAG_MS);
      return await signAnswer(env, route, input, sent, answer, Date.now());
    } catch {
      return json(route === "/sync" ? 400 : 500, { error: "rejected" });
    }
  },
} satisfies ExportedHandler<Env>;
