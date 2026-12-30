/**
 * Test-only Control API that mirrors api/ (Worker C2). Every value is invented. Used by Vitest, and as
 * a local server for screen checks (npm run mock-api). Nothing in src/ may import it.
 */
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

export const TOKEN = "test-only-control-token-not-a-real-one";
const REVIEW_TOKEN = "test-one-time-token";
const KEY = "ik_" + "a".repeat(64);
const iso = (deltaS) => new Date(Date.now() + deltaS * 1000).toISOString();

export function createState() {
  const layer = (n, name, status = "PROTECTIVE") => ({ layer_id: `SH-${String(n).padStart(2, "0")}`, name, status });
  return {
    overview: {
      kill_switch: { state: "OFF", engaged: false, changed_at: iso(-86400) },
      neon: { used_cu_hours: 78.4, budget_cu_hours: 100, cu_percent: 78.4, tier: "THROTTLE", tier_thresholds_percent: [75, 85, 95] },
      eac: { watermark_lag_ms: 41200, max_lag_ms: 120000, stale: false, daily_quota_percent: 4.2 },
      gateway: { state: "HEALTHY", reason: null, last_heartbeat_at: iso(-140) },
      channels: { active: 2, paused: 1, total: 3 },
      kv_cache: { status: "HEALTHY", read_only: true },
      generated_at: iso(0),
    },
    gates: {
      gates: [
        { gate: 1, name: "pre-flight", layers: [layer(12, "no plaintext credentials, wiped workspace"), layer(50, "hourly, weekly and pending caps"), layer(5, "24 h platform-IP history lock", "DECLINED")] },
        { gate: 2, name: "mid-flight", layers: [layer(15, "14-day warm-up volume ramp")] },
        { gate: 3, name: "post-flight", layers: [layer(25, "prospect lock and global suppression")] },
        { gate: 4, name: "hash lock", layers: [layer(26, "SHA-256 safety lock")] },
      ],
      rate_limits: { mail_hourly: 10, mail_daily: 40, mail_weekly: 200 },
      safety_guard: { status: "MATCH", sha256: { "core_os/safety_guard.py": "7".repeat(64), "core_os/shield.py": "d".repeat(64), "core_os/upe.py": "a".repeat(64) } },
      deliverability: Array.from({ length: 10 }, (_, i) => {
        const status = i === 3 ? "FAIL" : i === 9 ? "UNKNOWN" : "PASS";
        return { check_id: `CD-${String(i + 1).padStart(2, "0")}`, name: status === "UNKNOWN" ? null : `Deliverability check ${i + 1}`, status, checked_at: status === "UNKNOWN" ? null : iso(-3600) };
      }),
      rollout: [{ branch: "mail-b1", platform: "mail", wave: 5 }],
      channels: [{ channel: "mail", paused: false, reason: null, since: null }, { channel: "api", paused: true, reason: "Provider maintenance", since: iso(-7200) }],
    },
    reconciliation: {
      policy_decisions: [
        { decision_id: 902, job_id: "job-1", decision: "ALLOW", rule_triggered: "T1_REVALIDATED", jurisdiction: "IN", suppression_version: 318, decided_at: iso(-960) },
        { decision_id: 901, job_id: "job-9", decision: "DENY", rule_triggered: "GLOBAL_SUPPRESSION", jurisdiction: "US", suppression_version: null, decided_at: iso(-1900) },
      ],
      execution_ledger: [
        { entry_id: 41, job_id: "job-1", idempotency_key: KEY, from_state: "UNKNOWN", to_state: "RECONCILIATION_REQUIRED", fencing_token: 4, reason: "", recorded_at: iso(-900) },
      ],
      queue: ["SENT", "NOT_SENT", "UNKNOWN"].map((provider_check, i) => ({
        job_id: `job-${i + 1}`, idempotency_key: KEY, state: "RECONCILIATION_REQUIRED", branch: "mail-b1", channel: "mail", provider_check, since: iso(-900 - i * 60),
      })),
    },
    approvals: {
      triggers: ["MANUAL_AUTH_RECONSENT", "TWO_FACTOR_OWNER_VERIFY", "COMPLIANCE_REVIEW_HOLD", "UNKNOWN_SEND_RECONCILIATION", "CONSENT_CONFLICT", "ACCOUNT_OWNERSHIP_MISMATCH", "REPEATED_SECURITY_FAILURES"],
      tickets: [
        { ticket_id: "hitl_a1", trigger: "CONSENT_CONFLICT", state: "OPEN", subject_ref: "job-7", opened_at: iso(-240), deadline: iso(660), reviewer: null },
        { ticket_id: "hitl_a0", trigger: "COMPLIANCE_REVIEW_HOLD", state: "EXPIRED_AUTO_ABORT", subject_ref: "job-4", opened_at: iso(-7200), deadline: iso(-6300), reviewer: null },
      ],
    },
    channels: {
      channels: [{ channel: "mail", account_ref: "sales_mail_01", status: "ACTIVE", warmup_day: 9, warmup_daily_cap: 5, cooldown_until: null }],
      adapters: ["mail", "signal", "analytics", "media", "a10-web"].map((adapter, i) => ({ adapter, status: i === 3 ? "UNKNOWN" : "HEALTHY", checked_at: i === 3 ? null : iso(-500) })),
      warmup_tiers: [{ below_age_days: 2, max_sends_per_day: 0 }, { below_age_days: 7, max_sends_per_day: 2 }, { below_age_days: 14, max_sends_per_day: 5 }],
      cooldown_tiers: [{ strike: 1, cooldown_hours: 72 }, { strike: 2, cooldown_hours: 336 }, { strike: 3, cooldown_hours: null }],
    },
    ops: {
      backups: [
        { system: "AMB", status: "OK", last_backup_at: iso(-20000), restore_drills: [{ status: "OK", performed_at: iso(-200000) }] },
        { system: "BDB", status: "FAILED", last_backup_at: iso(-300000), restore_drills: [] },
        { system: "HBC", status: "UNKNOWN", last_backup_at: null, restore_drills: [] },
      ],
      dev_ledger: [
        { event_id: 12, kind: "MERGE", ref: "#3", commit_sha: "d2da45d5ac3296b01f57", status: "merged", recorded_at: iso(-30000) },
        { event_id: 11, kind: "CI", ref: "#3", commit_sha: null, status: "success", recorded_at: iso(-30600) },
      ],
      suppression: { version: 318, total: 1284 },
      a10_inbound: [{ event_id: "evt-1", outcome: "inbound_lead_suppressed", received_at: iso(-4000) }],
    },
  };
}

const fail = (status, code) => ({ status, body: { error: { code, fields: [] } } });
const ok = (body, status = 200) => ({ status, body });
/** Same strictness as the API: exact field names, reasons of 3 to 500 characters. */
const exact = (body, required, optional = []) =>
  body !== null && required.every((k) => k in body) && Object.keys(body).every((k) => required.includes(k) || optional.includes(k)) &&
  (body.reason === undefined || (body.reason.trim().length >= 3 && body.reason.length <= 500));

export function handle(state, method, path, body) {
  const p = path.replace(/^\/api\/v1\/control\//, "").split("/").map(decodeURIComponent);
  if (method === "GET") return p.length === 1 && Object.hasOwn(state, p[0]) ? ok(state[p[0]]) : fail(404, "NOT_FOUND");
  const audit = (action, target) => ({ audit_id: "audit-1", action, target, actor: "control:admin", role: "ADMIN", reason: body.reason ?? "operator decision", recorded_at: iso(0) });
  const invalid = fail(422, "VALIDATION_ERROR");

  if (p[0] === "kill-switch") {
    if (!exact(body, ["engaged", "reason"])) return invalid;
    state.overview.kill_switch = { state: body.engaged ? "ON" : "OFF", engaged: body.engaged, changed_at: iso(0) };
    return ok({ engaged: body.engaged, sync: "PUSHED", audit: audit(body.engaged ? "KILL_SWITCH_ON" : "KILL_SWITCH_OFF", "global") });
  }
  if (p[0] === "channels" && p[2] === "pause") {
    if (!exact(body, ["action", "reason"])) return invalid;
    const c = state.gates.channels.find((x) => x.channel === p[1]);
    if (!c) return fail(404, "CHANNEL_NOT_FOUND");
    Object.assign(c, { paused: body.action === "PAUSE", reason: body.reason, since: iso(0) });
    return ok({ channel: c.channel, paused: c.paused, audit: audit(`CHANNEL_${body.action}`, c.channel) });
  }
  if (p[0] === "reconciliation" && p[2] === "resolve") {
    if (!exact(body, ["action", "idempotency_key"], ["reason"])) return invalid;
    const item = state.reconciliation.queue.find((x) => x.job_id === p[1]);
    if (!item) return fail(404, "JOB_NOT_FOUND");
    if (item.idempotency_key !== body.idempotency_key) return fail(409, "IDEMPOTENCY_KEY_MISMATCH");
    if (item.provider_check !== (body.action === "CONFIRM" ? "SENT" : "NOT_SENT")) return fail(409, item.provider_check === "UNKNOWN" ? "PROVIDER_CHECK_REQUIRED" : "PROVIDER_CHECK_DISAGREES");
    state.reconciliation.queue = state.reconciliation.queue.filter((x) => x !== item);
    return ok({ job_id: item.job_id, idempotency_key: item.idempotency_key, state: body.action === "CONFIRM" ? "CONFIRMED" : "ABORTED", replayed: false, audit: audit(`RECONCILE_${body.action}`, item.job_id) });
  }
  if (p[0] === "approvals" && p[2] === "action") {
    if (!exact(body, ["action"], ["review_token", "reason"]) || (body.action === "APPROVE") !== ("review_token" in body)) return invalid;
    const t = state.approvals.tickets.find((x) => x.ticket_id === p[1]);
    if (!t) return fail(404, "TICKET_NOT_FOUND");
    if (body.action === "APPROVE" && body.review_token !== REVIEW_TOKEN) return fail(403, "REVIEW_TOKEN_INVALID");
    t.state = { REQUEST_TOKEN: "IN_REVIEW", APPROVE: "APPROVED", ABORT_RELEASE_LOCKS: "ABORTED" }[body.action];
    return ok({
      ticket_id: t.ticket_id, action: body.action, state: t.state, review_token: body.action === "REQUEST_TOKEN" ? REVIEW_TOKEN : null,
      locks_released: body.action === "ABORT_RELEASE_LOCKS" ? true : null, audit: audit(`APPROVAL_${body.action}`, t.ticket_id),
    });
  }
  if (p[0] === "onboarding" && p[1] === "start") {
    if (!exact(body, ["channel", "account_ref", "owner_authorized"], ["reason"]) || body.owner_authorized !== true) return invalid;
    return ok({ onboarding_id: "onb-1", channel: body.channel, account_ref: body.account_ref, status: "PENDING_OWNER_AUTH", audit: audit("ONBOARDING_START", body.account_ref) }, 202);
  }
  return fail(404, "NOT_FOUND");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const state = createState();
  const port = Number(process.env.PORT ?? 8000);
  createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const out = req.headers.authorization !== `Bearer ${TOKEN}` ? fail(401, "UNAUTHENTICATED")
      : handle(state, req.method, new URL(req.url, "http://localhost").pathname, raw ? JSON.parse(raw) : null);
    res.writeHead(out.status, { "Content-Type": "application/json" }).end(JSON.stringify(out.body));
  }).listen(port, "127.0.0.1", () => console.log(`Test Control API on http://127.0.0.1:${port}, token: ${TOKEN}`));
}
