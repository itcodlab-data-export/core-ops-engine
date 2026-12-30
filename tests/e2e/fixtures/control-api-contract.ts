/**
 * Control Plane API contract used by the E2E mocks, transcribed from the C2 branch
 * (feat/c2-control-plane-api: api/models/*.py, api/routers/*.py). ONE place to edit if api/ changes.
 * Every object is strict, like the Pydantic models: an unknown key fails.
 */
import { z } from "zod";

export const PREFIX = "/api/v1/control";

const at = z.iso.datetime({ offset: true });
const count = z.number().int().nonnegative();
const percent = z.number().nonnegative();
const reason = z.string().trim().min(3).max(500);
const channelName = z.string().regex(/^[a-z0-9][a-z0-9_-]{0,31}$/);
/** Opaque reference or HMAC. An e-mail address does not fit, so contact data cannot slip in. */
const ref = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}$/);
const idempotencyKey = z.string().regex(/^ik_[0-9a-f]{64}$/);

const audit = z.strictObject({
  audit_id: ref, recorded_at: at, target: ref, actor: ref, role: z.enum(["ADMIN", "OPERATOR"]), reason,
  action: z.enum(["KILL_SWITCH_ON", "KILL_SWITCH_OFF", "CHANNEL_PAUSE", "CHANNEL_RESUME", "RECONCILE_CONFIRM",
    "RECONCILE_SAFE_ABORT", "APPROVAL_REQUEST_TOKEN", "APPROVAL_APPROVE", "APPROVAL_ABORT_RELEASE_LOCKS",
    "ONBOARDING_START"]),
});

/** Same thresholds as core_os/cu_guard.py. */
export function cuTier(ratio: number): "NORMAL" | "THROTTLE" | "SOFT_STOP" | "HARD_STOP" {
  return ratio >= 0.95 ? "HARD_STOP" : ratio >= 0.85 ? "SOFT_STOP" : ratio >= 0.75 ? "THROTTLE" : "NORMAL";
}

const overview = z.strictObject({
  kill_switch: z.strictObject({ state: z.enum(["ON", "OFF", "UNKNOWN"]), engaged: z.boolean(), changed_at: at.nullable() }),
  neon: z.strictObject({
    used_cu_hours: z.number().nullable(), budget_cu_hours: z.number(), cu_percent: percent.nullable(),
    tier: z.enum(["NORMAL", "THROTTLE", "SOFT_STOP", "HARD_STOP"]),
    tier_thresholds_percent: z.tuple([z.number().int(), z.number().int(), z.number().int()]),
  }).refine((n) => n.tier === (n.cu_percent === null ? "HARD_STOP" : cuTier(n.cu_percent / 100)), "tier must follow the CU guard"),
  eac: z.strictObject({
    watermark_lag_ms: z.number().int().nullable(), max_lag_ms: z.number().int(), stale: z.boolean(),
    daily_quota_percent: percent.nullable(),
  }),
  gateway: z.strictObject({
    state: z.enum(["HEALTHY", "GATEWAY_DEGRADED", "UNKNOWN"]), reason: z.string().nullable(), last_heartbeat_at: at.nullable(),
  }),
  channels: z.strictObject({ active: count, paused: count, total: count }),
  kv_cache: z.strictObject({ status: z.enum(["HEALTHY", "DEGRADED", "DISABLED", "UNKNOWN"]), read_only: z.literal(true) }),
  generated_at: at,
});

const gates = z.strictObject({
  gates: z.array(z.strictObject({
    gate: z.number().int().min(1).max(4), name: z.string(),
    layers: z.array(z.strictObject({ layer_id: z.string(), name: z.string(), status: z.enum(["PROTECTIVE", "DECLINED"]) })),
  })).length(4),
  rate_limits: z.record(z.string(), z.number().int()),
  safety_guard: z.strictObject({
    status: z.enum(["MATCH", "SAFETY_LOCK_MISMATCH", "SAFETY_LOCK_UNREADABLE"]), sha256: z.record(z.string(), z.string()),
  }),
  deliverability: z.array(z.strictObject({
    check_id: z.string().regex(/^CD-(0[1-9]|10)$/), name: z.string().nullable(),
    status: z.enum(["PASS", "FAIL", "UNKNOWN"]), checked_at: at.nullable(),
  })).refine((c) => new Set(c.map((x) => x.check_id)).size === c.length, "duplicate deliverability check"),
  rollout: z.array(z.strictObject({ branch: ref, platform: ref, wave: z.literal([2, 5, 15, 50]) })),
  channels: z.array(z.strictObject({ channel: channelName, paused: z.boolean(), reason: z.string().nullable(), since: at.nullable() })),
});

const jobState = z.enum(["PENDING", "DISPATCHING", "ACCEPTED", "CONFIRMED", "UNKNOWN", "RECONCILIATION_REQUIRED", "ABORTED"]);
const reconciliation = z.strictObject({
  policy_decisions: z.array(z.strictObject({
    decision_id: z.number().int(), job_id: ref, decision: z.enum(["ALLOW", "DENY", "HOLD"]), rule_triggered: z.string(),
    jurisdiction: z.string(), suppression_version: z.number().int().nullable(), decided_at: at,
  })),
  execution_ledger: z.array(z.strictObject({
    entry_id: z.number().int(), job_id: ref, idempotency_key: idempotencyKey, from_state: z.union([z.literal("NEW"), jobState]),
    to_state: jobState, fencing_token: count, reason: z.string(), recorded_at: at,
  })),
  queue: z.array(z.strictObject({
    job_id: ref, idempotency_key: idempotencyKey, state: z.enum(["UNKNOWN", "RECONCILIATION_REQUIRED"]), branch: ref,
    channel: ref, provider_check: z.enum(["SENT", "NOT_SENT", "UNKNOWN"]), since: at,
  })),
});

export const TRIGGERS = ["MANUAL_AUTH_RECONSENT", "TWO_FACTOR_OWNER_VERIFY", "COMPLIANCE_REVIEW_HOLD",
  "UNKNOWN_SEND_RECONCILIATION", "CONSENT_CONFLICT", "ACCOUNT_OWNERSHIP_MISMATCH", "REPEATED_SECURITY_FAILURES"] as const;
const ticketState = z.enum(["OPEN", "IN_REVIEW", "APPROVED", "ABORTED", "EXPIRED_AUTO_ABORT"]);
const approvalAction = z.enum(["REQUEST_TOKEN", "APPROVE", "ABORT_RELEASE_LOCKS"]);
const STATE_AFTER = { REQUEST_TOKEN: "IN_REVIEW", APPROVE: "APPROVED", ABORT_RELEASE_LOCKS: "ABORTED" } as const;

const channels = z.strictObject({
  channels: z.array(z.strictObject({
    channel: channelName, account_ref: ref, status: z.enum(["ACTIVE", "INACTIVE", "COOLDOWN", "SUSPENDED", "RETIRED"]),
    warmup_day: count.nullable(), warmup_daily_cap: count.nullable(), cooldown_until: at.nullable(),
  })),
  adapters: z.array(z.strictObject({
    adapter: ref, status: z.enum(["HEALTHY", "DEGRADED", "DOWN", "UNKNOWN"]), checked_at: at.nullable(),
  })).length(5),
  warmup_tiers: z.array(z.strictObject({ below_age_days: z.number().int().positive(), max_sends_per_day: count })),
  cooldown_tiers: z.array(z.strictObject({ strike: z.number().int().min(1), cooldown_hours: z.number().int().nullable() })),
});

const run = z.enum(["OK", "FAILED", "UNKNOWN"]);
const ops = z.strictObject({
  backups: z.array(z.strictObject({
    system: z.enum(["AMB", "BDB", "HBC"]), status: run, last_backup_at: at.nullable(),
    restore_drills: z.array(z.strictObject({ status: run, performed_at: at })),
  })).refine((b) => b.map((x) => x.system).sort().join() === "AMB,BDB,HBC", "AMB, BDB and HBC once each"),
  dev_ledger: z.array(z.strictObject({
    event_id: z.number().int(), kind: z.enum(["PR", "CI", "MERGE", "NOTE"]), ref: z.string(), commit_sha: z.string().nullable(),
    status: z.string(), recorded_at: at,
  })),
  suppression: z.strictObject({ version: count, total: count }),
  a10_inbound: z.array(z.strictObject({ event_id: ref, outcome: z.string(), received_at: at })),
});

const none = z.undefined();
export const ENDPOINTS = {
  overview: { method: "GET", path: "/overview", ok: 200, request: none, response: overview },
  killSwitch: {
    method: "POST", path: "/kill-switch", ok: 200,
    request: z.strictObject({ engaged: z.boolean(), reason }),
    response: z.strictObject({ engaged: z.boolean(), sync: z.enum(["PUSHED", "PENDING_RETRY"]), audit }),
  },
  gates: { method: "GET", path: "/gates", ok: 200, request: none, response: gates },
  channelPause: {
    method: "POST", path: "/channels/{channel}/pause", ok: 200,
    request: z.strictObject({ action: z.enum(["PAUSE", "RESUME"]), reason }),
    response: z.strictObject({ channel: channelName, paused: z.boolean(), audit }),
  },
  reconciliation: { method: "GET", path: "/reconciliation", ok: 200, request: none, response: reconciliation },
  reconciliationResolve: {
    method: "POST", path: "/reconciliation/{job_id}/resolve", ok: 200,
    request: z.strictObject({ action: z.enum(["CONFIRM", "SAFE_ABORT"]), idempotency_key: idempotencyKey, reason: reason.optional() }),
    response: z.strictObject({
      job_id: ref, idempotency_key: idempotencyKey, state: z.enum(["CONFIRMED", "ABORTED"]), replayed: z.boolean(), audit: audit.nullable(),
    }),
  },
  approvals: {
    method: "GET", path: "/approvals", ok: 200, request: none,
    response: z.strictObject({
      triggers: z.array(z.enum(TRIGGERS)),
      tickets: z.array(z.strictObject({
        ticket_id: ref, trigger: z.enum(TRIGGERS), state: ticketState, subject_ref: ref, opened_at: at, deadline: at,
        reviewer: ref.nullable(),
      })),
    }),
  },
  approvalAction: {
    method: "POST", path: "/approvals/{ticket_id}/action", ok: 200,
    request: z.strictObject({
      action: approvalAction, review_token: z.string().min(16).max(512).nullish(), reason: reason.optional(),
    }).refine((r) => (r.action === "APPROVE") === (r.review_token != null), "review_token is for APPROVE, and only for it"),
    response: z.strictObject({
      ticket_id: ref, action: approvalAction, state: ticketState, review_token: z.string().nullable(),
      locks_released: z.boolean().nullable(), audit,
    }).refine((r) => r.state === STATE_AFTER[r.action] && (r.review_token !== null) === (r.action === "REQUEST_TOKEN")
      && (r.locks_released !== null) === (r.action === "ABORT_RELEASE_LOCKS"), "result must fit the action"),
  },
  channels: { method: "GET", path: "/channels", ok: 200, request: none, response: channels },
  onboardingStart: {
    method: "POST", path: "/onboarding/start", ok: 202,
    request: z.strictObject({ channel: channelName, account_ref: ref, owner_authorized: z.literal(true), reason: reason.optional() }),
    response: z.strictObject({
      onboarding_id: ref, channel: channelName, account_ref: ref, status: z.enum(["PENDING_OWNER_AUTH", "IN_PROGRESS"]), audit,
    }),
  },
  ops: { method: "GET", path: "/ops", ok: 200, request: none, response: ops },
} as const;

export type EndpointName = keyof typeof ENDPOINTS;
export type ResponseOf<K extends EndpointName> = z.infer<(typeof ENDPOINTS)[K]["response"]>;
export type RequestOf<K extends EndpointName> = z.infer<(typeof ENDPOINTS)[K]["request"]>;
export type Audit = z.infer<typeof audit>;
