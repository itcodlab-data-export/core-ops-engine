// EAC decision logic. Must match core_os/eac.py; both are replayed against
// contracts/eac_contract.json in CI so the two sides cannot drift.

export type Verdict = "ALLOW" | "DENY" | "HOLD";
export interface Answer {
  verdict: Verdict;
  reason: string;
}

export interface Lock {
  job_id: string;
  fencing_token: number;
  expires_at_ms: number;
}

export interface StateView {
  killSwitch(): boolean;
  watermarkMs(): number | null;
  suppressionVersion(): number;
  isSuppressed(contactHmac: string): boolean;
  lock(prospectKey: string): Lock | null;
}

export interface RevalidateRequest {
  job_id: string;
  prospect_key: string;
  contact_hmac: string;
  fencing_token: number;
  suppression_version: number;
}

export interface SyncPayload {
  watermark_ms: number;
  suppression_version: number;
  suppress?: string[];
  locks_upsert?: Array<{ prospect_key: string; job_id: string; fencing_token: number; expires_at_ms: number }>;
  locks_release?: Array<{ prospect_key: string; job_id: string }>;
  kill_switch?: boolean;
  kill_switch_version?: number;
}

export const DEFAULT_MAX_LAG_MS = 120_000;

const isNonEmptyString = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);

export function decide(state: StateView, raw: unknown, nowMs: number, maxLagMs = DEFAULT_MAX_LAG_MS): Answer {
  const req = (raw ?? {}) as Record<string, unknown>;
  if (typeof raw !== "object" || raw === null) return { verdict: "DENY", reason: "BAD_REQUEST" };
  for (const k of ["job_id", "prospect_key", "contact_hmac"]) {
    if (!isNonEmptyString(req[k])) return { verdict: "DENY", reason: "BAD_REQUEST" };
  }
  if (!isInt(req.fencing_token) || !isInt(req.suppression_version)) return { verdict: "DENY", reason: "BAD_REQUEST" };
  const r = req as unknown as RevalidateRequest;

  if (state.killSwitch()) return { verdict: "DENY", reason: "KILL_SWITCH" };
  const wm = state.watermarkMs();
  if (wm === null) return { verdict: "HOLD", reason: "NO_WATERMARK" };
  if (nowMs - wm > maxLagMs) return { verdict: "HOLD", reason: "STALE_WATERMARK" };
  if (state.isSuppressed(r.contact_hmac)) return { verdict: "DENY", reason: "SUPPRESSED" };
  if (r.suppression_version !== state.suppressionVersion()) return { verdict: "HOLD", reason: "VERSION_MISMATCH" };
  const lock = state.lock(r.prospect_key);
  if (!lock || lock.job_id !== r.job_id || lock.expires_at_ms <= nowMs) return { verdict: "HOLD", reason: "NO_LOCK" };
  if (lock.fencing_token !== r.fencing_token) return { verdict: "DENY", reason: "STALE_FENCE" };
  return { verdict: "ALLOW", reason: "OK" };
}

export function validateSync(raw: unknown): SyncPayload {
  if (typeof raw !== "object" || raw === null) throw new Error("payload must be an object");
  const p = raw as Record<string, unknown>;
  if (!isInt(p.watermark_ms) || !isInt(p.suppression_version)) {
    throw new Error("watermark_ms and suppression_version must be integers");
  }
  for (const h of (p.suppress as unknown[] | undefined) ?? []) {
    if (!isNonEmptyString(h)) throw new Error("bad contact_hmac");
  }
  for (const l of (p.locks_upsert as Record<string, unknown>[] | undefined) ?? []) {
    if (!isNonEmptyString(l.prospect_key) || !isNonEmptyString(l.job_id) || !isInt(l.fencing_token) ||
        !isInt(l.expires_at_ms)) throw new Error("bad lock");
  }
  for (const l of (p.locks_release as Record<string, unknown>[] | undefined) ?? []) {
    if (!isNonEmptyString(l.prospect_key) || !isNonEmptyString(l.job_id)) throw new Error("bad release");
  }
  if (p.kill_switch !== undefined && typeof p.kill_switch !== "boolean") throw new Error("bad kill_switch");
  if (p.kill_switch_version !== undefined && (!isInt(p.kill_switch_version) || p.kill_switch_version < 0)) {
    throw new Error("bad kill_switch_version");
  }
  return p as unknown as SyncPayload;
}
