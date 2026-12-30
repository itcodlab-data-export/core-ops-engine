// Replays contracts/eac_contract.json (shared with core_os/eac.py) against the real Durable Object.
import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import contract from "../../../contracts/eac_contract.json";
import type { ExecutionAuthCoordinator } from "../src/index";

type Locks = Record<string, { job_id: string; fencing_token: number; expires_at_ms: number }>;
interface SeedState {
  kill_switch?: boolean;
  watermark_ms?: number | null;
  suppression_version?: number;
  suppressed?: string[];
  locks?: Locks;
}

function seed(sql: SqlStorage, s: SeedState): void {
  if (s.kill_switch) sql.exec(`INSERT INTO meta (k, v) VALUES ('kill_switch', '1')`);
  if (s.watermark_ms !== undefined && s.watermark_ms !== null) {
    sql.exec(`INSERT INTO meta (k, v) VALUES ('neon_sync_watermark_ts', ?)`, String(s.watermark_ms));
  }
  sql.exec(`INSERT INTO meta (k, v) VALUES ('suppression_version', ?)`, String(s.suppression_version ?? 0));
  for (const h of s.suppressed ?? []) sql.exec(`INSERT INTO suppressed (contact_hmac) VALUES (?)`, h);
  for (const [p, l] of Object.entries(s.locks ?? {})) {
    sql.exec(`INSERT INTO locks VALUES (?, ?, ?, ?)`, p, l.job_id, l.fencing_token, l.expires_at_ms);
  }
}

const stubFor = (name: string) => env.EAC.get(env.EAC.idFromName(name));

describe("revalidate contract", () => {
  for (const c of contract.revalidate) {
    it(c.name, async () => {
      const stub = stubFor(`contract-${c.name}`);
      const got = await runInDurableObject(stub, (instance: ExecutionAuthCoordinator, state) => {
        seed(state.storage.sql, c.state as SeedState);
        return instance.decideAt(c.request, c.now_ms, c.max_lag_ms);
      });
      expect(got).toEqual(c.expect);
    });
  }
});

describe("sync contract", () => {
  for (const c of contract.sync) {
    it(c.name, async () => {
      const stub = stubFor(`sync-${c.name}`);
      const got = await runInDurableObject(stub, (instance: ExecutionAuthCoordinator, state) => {
        seed(state.storage.sql, c.start as SeedState);
        for (const push of c.pushes) instance.sync(push);
        const sql = state.storage.sql;
        const locks: Locks = {};
        for (const r of sql.exec<{ prospect_key: string; job_id: string; fencing_token: number; expires_at_ms: number }>(
          `SELECT * FROM locks`).toArray()) {
          locks[r.prospect_key] = { job_id: r.job_id, fencing_token: r.fencing_token, expires_at_ms: r.expires_at_ms };
        }
        return {
          suppression_version: instance.suppressionVersion(),
          watermark_ms: instance.watermarkMs(),
          suppressed: sql.exec<{ contact_hmac: string }>(`SELECT contact_hmac FROM suppressed ORDER BY 1`)
            .toArray().map((r) => r.contact_hmac),
          kill_switch: instance.killSwitch(),
          locks,
        };
      });
      expect(got).toEqual({ ...c.expect, suppressed: [...c.expect.suppressed].sort() });
    });
  }
});
