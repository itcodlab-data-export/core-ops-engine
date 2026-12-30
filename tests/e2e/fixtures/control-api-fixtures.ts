/**
 * Deterministic Control API: fixture payloads plus a stateful page.route() interceptor.
 * No request reaches Neon, Cloudflare or a real API. Every request body and every response is
 * checked against control-api-contract.ts; anything off-contract is recorded in `problems`.
 */
import type { Page, Request, Route } from "@playwright/test";
import {
  ENDPOINTS, TRIGGERS, cuTier, type Audit, type EndpointName, type RequestOf, type ResponseOf,
} from "./control-api-contract";
import guard from "./safety-guard.json" with { type: "json" };

export const FIXED_NOW = "2026-12-31T06:00:00Z";
const ago = (minutes: number) => new Date(Date.parse(FIXED_NOW) - minutes * 60_000).toISOString();
export const REVIEW_TOKEN = "e2e-review-token-0001";
/** Test-only control token (C2 wants 32+ characters). */
export const CONTROL_TOKEN = `test-control-${"x".repeat(32)}`;
const DEFAULT_REASON = "operator decision";

type Ticket = ResponseOf<"approvals">["tickets"][number];
type Job = ResponseOf<"reconciliation">["queue"][number];
type Pause = ResponseOf<"gates">["channels"][number];

export function initialState() {
  const ticket = (ticket_id: string, trigger: Ticket["trigger"], opened: number): Ticket => ({
    ticket_id, trigger, state: "OPEN", subject_ref: `subject-${ticket_id}`, opened_at: ago(opened), deadline: ago(opened - 15), reviewer: null,
  });
  const job = (job_id: string, hex: string, provider_check: Job["provider_check"], since: number): Job => ({
    job_id, idempotency_key: `ik_${hex.repeat(64)}`, state: "RECONCILIATION_REQUIRED", branch: "mail-b1", channel: "mail",
    provider_check, since: ago(since),
  });
  return {
    killSwitch: { engaged: false, changed_at: null as string | null },
    pauses: [
      { channel: "mail", paused: false, reason: null, since: null },
      { channel: "meta_official_api", paused: false, reason: null, since: null },
      { channel: "x_official_api", paused: true, reason: "quota review", since: ago(90) },
    ] as Pause[],
    // 001 was sent (only CONFIRM is allowed), 002 was not (only SAFE_ABORT), 003 has no answer yet (neither).
    queue: [job("job-recon-001", "a", "SENT", 22), job("job-recon-002", "b", "NOT_SENT", 47), job("job-recon-003", "c", "UNKNOWN", 5)],
    resolved: new Map<string, ResponseOf<"reconciliationResolve">>(),
    tickets: [ticket("hitl_001", "COMPLIANCE_REVIEW_HOLD", 4), ticket("hitl_002", "CONSENT_CONFLICT", 6)],
    audits: 0,
  };
}
export type State = ReturnType<typeof initialState>;

export interface Reply { status: number; body: unknown }
export interface Call { name: EndpointName; params: Record<string, string>; body: unknown; status: number }

export const fail = (status: number, code: string): Reply => ({ status, body: { error: { code, fields: [] } } });

/** Pure request handler, so the contract tests can run it without a browser. `body` is already valid. */
export function handle(s: State, name: EndpointName, params: Record<string, string>, body: unknown): Reply {
  const ok = <K extends EndpointName>(k: K, payload: ResponseOf<K>): Reply => ({ status: ENDPOINTS[k].ok, body: payload });
  const audit = (action: Audit["action"], target: string, reason?: string): Audit => ({
    audit_id: `audit-${++s.audits}`, recorded_at: FIXED_NOW, action, target, actor: "control:admin", role: "ADMIN", reason: reason ?? DEFAULT_REASON,
  });
  switch (name) {
    case "overview": {
      const paused = s.pauses.filter((p) => p.paused).length;
      return ok("overview", {
        kill_switch: { state: s.killSwitch.engaged ? "ON" : "OFF", ...s.killSwitch },
        neon: { used_cu_hours: 41.5, budget_cu_hours: 100, cu_percent: 41.5, tier: cuTier(0.415), tier_thresholds_percent: [75, 85, 95] },
        eac: { watermark_lag_ms: 5000, max_lag_ms: 120_000, stale: false, daily_quota_percent: 12.5 },
        gateway: { state: "HEALTHY", reason: null, last_heartbeat_at: ago(1) },
        channels: { active: s.pauses.length - paused, paused, total: s.pauses.length },
        kv_cache: { status: "HEALTHY", read_only: true }, generated_at: FIXED_NOW,
      });
    }
    case "killSwitch": {
      const b = body as RequestOf<"killSwitch">;
      s.killSwitch = { engaged: b.engaged, changed_at: FIXED_NOW };
      return ok("killSwitch", {
        engaged: b.engaged, sync: "PUSHED", audit: audit(b.engaged ? "KILL_SWITCH_ON" : "KILL_SWITCH_OFF", "global", b.reason),
      });
    }
    case "gates": return ok("gates", {
      gates: ["pre-flight", "mid-flight", "post-flight", "hash lock"].map((gateName, i) => ({
        gate: i + 1, name: gateName,
        layers: guard.layers.filter((l) => l.gate === i + 1)
          .map((l) => ({ layer_id: l.layer_id, name: l.name, status: l.status as "PROTECTIVE" | "DECLINED" })),
      })),
      rate_limits: guard.rate_limits,
      safety_guard: {
        status: "MATCH",
        sha256: Object.fromEntries(["safety_guard", "shield", "upe"].map((f) => [`core_os/${f}.py`, "0".repeat(64)])),
      },
      deliverability: Array.from({ length: 10 }, (_, i) => ({
        check_id: `CD-${String(i + 1).padStart(2, "0")}`, name: null, status: "PASS" as const, checked_at: ago(10),
      })),
      rollout: [{ branch: "mail-b1", platform: "mail", wave: 5 }],
      channels: s.pauses,
    });
    case "channelPause": {
      const b = body as RequestOf<"channelPause">;
      const c = s.pauses.find((x) => x.channel === params.channel);
      if (!c) return fail(404, "CHANNEL_NOT_FOUND");
      const paused = b.action === "PAUSE";
      Object.assign(c, { paused, reason: paused ? b.reason : null, since: paused ? FIXED_NOW : null });
      return ok("channelPause", { channel: c.channel, paused, audit: audit(`CHANNEL_${b.action}`, c.channel, b.reason) });
    }
    case "reconciliation": return ok("reconciliation", {
      policy_decisions: s.queue.map((j, i) => ({
        decision_id: i + 1, job_id: j.job_id, decision: "ALLOW", rule_triggered: "T1_REVALIDATED", jurisdiction: "US",
        suppression_version: 4, decided_at: j.since,
      })),
      execution_ledger: s.queue.map((j, i) => ({
        entry_id: i + 1, job_id: j.job_id, idempotency_key: j.idempotency_key, from_state: "UNKNOWN",
        to_state: "RECONCILIATION_REQUIRED", fencing_token: 1, reason: "awaiting provider sent check", recorded_at: j.since,
      })),
      queue: s.queue,
    });
    case "reconciliationResolve": {
      const b = body as RequestOf<"reconciliationResolve">;
      const [state, evidence] = b.action === "CONFIRM" ? (["CONFIRMED", "SENT"] as const) : (["ABORTED", "NOT_SENT"] as const);
      const id = params.job_id!;
      const done = s.resolved.get(id);
      const job = s.queue.find((j) => j.job_id === id);
      const key = done?.idempotency_key ?? job?.idempotency_key;
      if (!key) return fail(404, "JOB_NOT_FOUND");
      if (key !== b.idempotency_key) return fail(409, "IDEMPOTENCY_KEY_MISMATCH");
      if (done) return done.state === state ? ok("reconciliationResolve", { ...done, replayed: true }) : fail(409, "ALREADY_RESOLVED");
      if (job!.provider_check !== evidence) {
        return fail(409, job!.provider_check === "UNKNOWN" ? "PROVIDER_CHECK_REQUIRED" : "PROVIDER_CHECK_DISAGREES");
      }
      const result = { job_id: id, idempotency_key: key, state, replayed: false, audit: audit(`RECONCILE_${b.action}`, id, b.reason) };
      s.resolved.set(id, result);
      s.queue = s.queue.filter((j) => j !== job);
      return ok("reconciliationResolve", result);
    }
    case "approvals": return ok("approvals", { triggers: [...TRIGGERS], tickets: s.tickets });
    case "approvalAction": {
      const b = body as RequestOf<"approvalAction">;
      const t = s.tickets.find((x) => x.ticket_id === params.ticket_id);
      if (!t) return fail(404, "TICKET_NOT_FOUND");
      if (t.state !== "OPEN" && t.state !== "IN_REVIEW") return fail(409, "TICKET_CLOSED");
      if (b.action === "APPROVE" && t.state !== "IN_REVIEW") return fail(409, "REVIEW_NOT_STARTED");
      if (b.action === "APPROVE" && b.review_token !== REVIEW_TOKEN) return fail(403, "REVIEW_TOKEN_INVALID");
      t.state = b.action === "REQUEST_TOKEN" ? "IN_REVIEW" : b.action === "APPROVE" ? "APPROVED" : "ABORTED";
      t.reviewer = "control:admin";
      return ok("approvalAction", {
        ticket_id: t.ticket_id, action: b.action, state: t.state, review_token: b.action === "REQUEST_TOKEN" ? REVIEW_TOKEN : null,
        locks_released: b.action === "ABORT_RELEASE_LOCKS" ? true : null, audit: audit(`APPROVAL_${b.action}`, t.ticket_id, b.reason),
      });
    }
    case "channels": return ok("channels", {
      channels: [
        { channel: "mail", account_ref: "acct-mail-01", status: "ACTIVE", warmup_day: 9, warmup_daily_cap: 5, cooldown_until: null },
        { channel: "x_official_api", account_ref: "acct-x-01", status: "COOLDOWN", warmup_day: null, warmup_daily_cap: null, cooldown_until: ago(-600) },
      ],
      adapters: ["mail", "signal", "analytics", "media", "a10-web"].map((adapter) => ({ adapter, status: "HEALTHY" as const, checked_at: ago(2) })),
      warmup_tiers: guard.warmup_ramp.map(([d, n]) => ({ below_age_days: d!, max_sends_per_day: n! })),
      cooldown_tiers: [
        { strike: 1, cooldown_hours: guard.rate_limits.strike_1_hours }, { strike: 2, cooldown_hours: guard.rate_limits.strike_2_hours },
        { strike: guard.rate_limits.strikes_to_retire, cooldown_hours: null },
      ],
    });
    case "onboardingStart": {
      const b = body as RequestOf<"onboardingStart">;
      return ok("onboardingStart", {
        onboarding_id: "onb-001", channel: b.channel, account_ref: b.account_ref, status: "PENDING_OWNER_AUTH",
        audit: audit("ONBOARDING_START", b.account_ref, b.reason),
      });
    }
    case "ops": return ok("ops", {
      backups: (["AMB", "BDB", "HBC"] as const).map((system) => ({
        system, status: "OK" as const, last_backup_at: ago(360), restore_drills: [{ status: "OK" as const, performed_at: ago(1440) }],
      })),
      dev_ledger: [{ event_id: 1, kind: "PR", ref: "#3", commit_sha: null, status: "merged", recorded_at: ago(700) }],
      suppression: { version: 4, total: 4 },
      a10_inbound: [{ event_id: "evt-1", outcome: "inbound_lead_suppressed", received_at: ago(30) }],
    });
  }
}

const PATTERNS = (Object.keys(ENDPOINTS) as EndpointName[]).map((name) => ({
  name,
  // Any prefix is accepted: /api/v1/control/overview directly, or a dashboard proxy such as /api/control/overview.
  re: new RegExp(`^(?:/[^/]+)*?${ENDPOINTS[name].path.replace(/\{(\w+)\}/g, "(?<$1>[^/]+)")}/?$`),
}));

export type Match =
  | { kind: "endpoint"; name: EndpointName; params: Record<string, string> }
  | { kind: "wrong-method" } | { kind: "none" };

export function matchEndpoint(method: string, pathname: string): Match {
  let pathSeen = false;
  for (const { name, re } of PATTERNS) {
    const m = re.exec(pathname);
    if (!m) continue;
    pathSeen = true;
    if (ENDPOINTS[name].method === method) {
      const params = Object.fromEntries(Object.entries(m.groups ?? {}).map(([k, v]) => [k, decodeURIComponent(v)]));
      return { kind: "endpoint", name, params };
    }
  }
  return pathSeen ? { kind: "wrong-method" } : { kind: "none" };
}

/** Page routes and API paths share names (/gates, /ops): only data requests are API calls. */
export function isDataRequest(r: Pick<Request, "resourceType" | "headers" | "url">): boolean {
  const next = r.headers()["rsc"] !== undefined || new URL(r.url()).searchParams.has("_rsc");
  return ["fetch", "xhr"].includes(r.resourceType()) && !next;
}

export class ControlApiMock {
  readonly state = initialState();
  readonly calls: Call[] = [];
  readonly problems: string[] = [];
  /** The dashboard's session cookie, as the mock sees it. Sign-in specs start with false. */
  signedIn = true;
  /** Endpoints that answer with this error instead of data. */
  readonly faults = new Map<EndpointName, Reply>();

  constructor(private readonly appOrigin: string) {}

  async install(page: Page): Promise<void> {
    await page.route("**/*", (route) => this.onRoute(route));
  }

  callsTo(name: EndpointName): Call[] {
    return this.calls.filter((c) => c.name === name);
  }

  /** What GET /gates answers, for specs that compare the page with its data. */
  gatesBody(): ResponseOf<"gates"> {
    return handle(this.state, "gates", {}, undefined).body as ResponseOf<"gates">;
  }

  private async onRoute(route: Route): Promise<void> {
    const req = route.request();
    if (!isDataRequest(req)) return route.continue();
    const url = new URL(req.url());
    const where = `${req.method()} ${url.origin}${url.pathname}`;
    if (url.pathname === "/session" && url.origin === this.appOrigin) return this.onSession(route);
    const m = matchEndpoint(req.method(), url.pathname);
    if (m.kind !== "endpoint") {
      const own = url.origin === this.appOrigin && !url.pathname.startsWith("/api/");
      if (m.kind === "none" && own) return route.continue(); // the app's own assets
      return this.reject(route, `${m.kind === "none" ? "not in the contract" : "wrong method"}: ${where}`);
    }
    if (!this.signedIn) return this.send(route, fail(401, "UNAUTHENTICATED"));
    const spec = ENDPOINTS[m.name];
    let body: unknown;
    try {
      body = req.postData() ? req.postDataJSON() : undefined;
    } catch {
      return this.reject(route, `body is not JSON: ${where}`);
    }
    const parsed = spec.request.safeParse(body);
    if (!parsed.success) return this.reject(route, `request off contract: ${where}: ${parsed.error.message}`);
    const reply = this.faults.get(m.name) ?? handle(this.state, m.name, m.params, body);
    if (reply.status === spec.ok) {
      const out = spec.response.safeParse(reply.body);
      if (!out.success) this.problems.push(`fixture off contract: ${where}: ${out.error.message}`);
    }
    this.calls.push({ name: m.name, params: m.params, body, status: reply.status });
    return this.send(route, reply);
  }

  /** The dashboard's own POST / DELETE /session. The real one is covered by live/live-smoke.spec.ts. */
  private onSession(route: Route): Promise<void> {
    const req = route.request();
    if (req.method() === "DELETE") this.signedIn = false;
    else if ((req.postDataJSON() as { token?: string } | null)?.token === CONTROL_TOKEN) this.signedIn = true;
    else return this.send(route, fail(401, "UNAUTHENTICATED"));
    // The real route answers 204. A route.fulfill() with 204 is reported as net::ERR_ABORTED by current Chromium
    // even though the page gets the answer, so the stand-in answers 200 with an empty object (res.ok either way).
    return this.send(route, { status: 200, body: {} });
  }

  private reject(route: Route, problem: string): Promise<void> {
    this.problems.push(problem);
    return this.send(route, fail(501, problem));
  }

  private send(route: Route, reply: Reply): Promise<void> {
    const origin = route.request().headers()["origin"] ?? this.appOrigin;
    return route.fulfill({
      status: reply.status, contentType: "application/json", body: JSON.stringify(reply.body),
      headers: { "access-control-allow-origin": origin, "access-control-allow-credentials": "true", "cache-control": "no-store" },
    });
  }
}
