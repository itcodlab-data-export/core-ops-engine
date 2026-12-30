/** Wire contract of the control plane API: a field-for-field match of api/models/*.py (Worker C2). */
import { bool, type Infer, list, literalTrue, num, obj, oneOf, opt, record, str } from "./schema";

const audit = obj({ audit_id: str, action: str, target: str, actor: str, role: oneOf("ADMIN", "OPERATOR"), reason: str, recorded_at: str });
const PROVIDER_CHECK = ["SENT", "NOT_SENT", "UNKNOWN"] as const;

/* Overview */
export const overview = obj({
  kill_switch: obj({ state: oneOf("ON", "OFF", "UNKNOWN"), engaged: bool, changed_at: opt(str) }),
  neon: obj({
    used_cu_hours: opt(num),
    budget_cu_hours: num,
    cu_percent: opt(num),
    tier: oneOf("NORMAL", "THROTTLE", "SOFT_STOP", "HARD_STOP"),
    tier_thresholds_percent: list(num),
  }),
  eac: obj({ watermark_lag_ms: opt(num), max_lag_ms: num, stale: bool, daily_quota_percent: opt(num) }),
  gateway: obj({ state: oneOf("HEALTHY", "GATEWAY_DEGRADED", "UNKNOWN"), reason: opt(str), last_heartbeat_at: opt(str) }),
  channels: obj({ active: num, paused: num, total: num }),
  kv_cache: obj({ status: oneOf("HEALTHY", "DEGRADED", "DISABLED", "UNKNOWN"), read_only: literalTrue }),
  generated_at: str,
});
export const killSwitchResult = obj({ engaged: bool, sync: oneOf("PUSHED", "PENDING_RETRY"), audit });

/* Gates */
export const gates = obj({
  gates: list(obj({ gate: num, name: str, layers: list(obj({ layer_id: str, name: str, status: oneOf("PROTECTIVE", "DECLINED") })) })),
  rate_limits: record(num),
  safety_guard: obj({ status: oneOf("MATCH", "SAFETY_LOCK_MISMATCH", "SAFETY_LOCK_UNREADABLE"), sha256: record(str) }),
  deliverability: list(obj({ check_id: str, name: opt(str), status: oneOf("PASS", "FAIL", "UNKNOWN"), checked_at: opt(str) })),
  rollout: list(obj({ branch: str, platform: str, wave: num })),
  channels: list(obj({ channel: str, paused: bool, reason: opt(str), since: opt(str) })),
});
export const pauseResult = obj({ channel: str, paused: bool, audit });

/* Reconciliation */
export const reconciliation = obj({
  policy_decisions: list(
    obj({
      decision_id: num, job_id: str, decision: oneOf("ALLOW", "DENY", "HOLD"), rule_triggered: str,
      jurisdiction: str, suppression_version: opt(num), decided_at: str,
    }),
  ),
  execution_ledger: list(
    obj({
      entry_id: num, job_id: str, idempotency_key: str, from_state: str, to_state: str,
      fencing_token: num, reason: str, recorded_at: str,
    }),
  ),
  queue: list(
    obj({
      job_id: str, idempotency_key: str, state: oneOf("UNKNOWN", "RECONCILIATION_REQUIRED"), branch: str,
      channel: str, provider_check: oneOf(...PROVIDER_CHECK), since: str,
    }),
  ),
});
export const resolveResult = obj({
  job_id: str, idempotency_key: str, state: oneOf("CONFIRMED", "ABORTED"), replayed: bool, audit: opt(audit),
});

/* Approvals */
export const TRIGGERS = [
  "MANUAL_AUTH_RECONSENT", "TWO_FACTOR_OWNER_VERIFY", "COMPLIANCE_REVIEW_HOLD", "UNKNOWN_SEND_RECONCILIATION",
  "CONSENT_CONFLICT", "ACCOUNT_OWNERSHIP_MISMATCH", "REPEATED_SECURITY_FAILURES",
] as const;
const ticketState = oneOf("OPEN", "IN_REVIEW", "APPROVED", "ABORTED", "EXPIRED_AUTO_ABORT");
export const approvals = obj({
  triggers: list(oneOf(...TRIGGERS)),
  tickets: list(
    obj({ ticket_id: str, trigger: oneOf(...TRIGGERS), state: ticketState, subject_ref: str, opened_at: str, deadline: str, reviewer: opt(str) }),
  ),
});
export const approvalResult = obj({
  ticket_id: str, action: oneOf("REQUEST_TOKEN", "APPROVE", "ABORT_RELEASE_LOCKS"), state: ticketState,
  review_token: opt(str), locks_released: opt(bool), audit,
});

/* Channels */
export const channels = obj({
  channels: list(
    obj({
      channel: str, account_ref: str, status: oneOf("ACTIVE", "INACTIVE", "COOLDOWN", "SUSPENDED", "RETIRED"),
      warmup_day: opt(num), warmup_daily_cap: opt(num), cooldown_until: opt(str),
    }),
  ),
  adapters: list(obj({ adapter: str, status: oneOf("HEALTHY", "DEGRADED", "DOWN", "UNKNOWN"), checked_at: opt(str) })),
  warmup_tiers: list(obj({ below_age_days: num, max_sends_per_day: num })),
  cooldown_tiers: list(obj({ strike: num, cooldown_hours: opt(num) })),
});
export const onboardingResult = obj({
  onboarding_id: str, channel: str, account_ref: str, status: oneOf("PENDING_OWNER_AUTH", "IN_PROGRESS"), audit,
});

/* Operations */
export const BACKUP_SYSTEMS = ["AMB", "BDB", "HBC"] as const;
const runStatus = oneOf("OK", "FAILED", "UNKNOWN");
export const ops = obj({
  backups: list(
    obj({
      system: oneOf(...BACKUP_SYSTEMS), status: runStatus, last_backup_at: opt(str),
      restore_drills: list(obj({ status: runStatus, performed_at: str })),
    }),
  ),
  dev_ledger: list(
    obj({ event_id: num, kind: oneOf("PR", "CI", "MERGE", "NOTE"), ref: str, commit_sha: opt(str), status: str, recorded_at: str }),
  ),
  suppression: obj({ version: num, total: num }),
  a10_inbound: list(obj({ event_id: str, outcome: str, received_at: str })),
});

export type Overview = Infer<typeof overview>;
export type Gates = Infer<typeof gates>;
export type Reconciliation = Infer<typeof reconciliation>;
export type QueueItem = Reconciliation["queue"][number];
export type Approvals = Infer<typeof approvals>;
export type Ticket = Approvals["tickets"][number];
export type Channels = Infer<typeof channels>;
export type OnboardingResult = Infer<typeof onboardingResult>;
export type Ops = Infer<typeof ops>;

/* Request bodies. The API forbids unknown fields, so these are exact. */
export type KillSwitchBody = { engaged: boolean; reason: string };
export type PauseBody = { action: "PAUSE" | "RESUME"; reason: string };
export type ResolveBody = { action: "CONFIRM" | "SAFE_ABORT"; idempotency_key: string; reason: string };
export type ApprovalBody =
  | { action: "REQUEST_TOKEN" }
  | { action: "APPROVE"; review_token: string }
  | { action: "ABORT_RELEASE_LOCKS"; reason: string };
export type OnboardingBody = { channel: string; account_ref: string; owner_authorized: true };

/** The API trims a reason and wants 3 to 500 characters. */
export const reasonOk = (v: string): boolean => v.trim().length >= 3 && v.trim().length <= 500;
