import * as c from "./contract";
import { ContractError, type Parser } from "./schema";

export type ApiErrorKind = "network" | "timeout" | "signin" | "forbidden" | "http" | "contract";

export class ApiError extends Error {
  constructor(readonly kind: ApiErrorKind, message: string, readonly code: string | null = null) {
    super(message);
    this.name = "ApiError";
  }
}

export const TIMEOUT_MS = 15_000;
/** Same origin on purpose: src/lib/proxy.ts passes these on to NEXT_PUBLIC_CONTROL_API_URL. */
const PREFIX = "/api/v1/control";

const MESSAGES: Record<string, string> = {
  API_URL_NOT_SET: "NEXT_PUBLIC_CONTROL_API_URL is not set, so this dashboard has no Control API to read from.",
  UPSTREAM_UNREACHABLE: "The Control API could not be reached.",
  UPSTREAM_TIMEOUT: "The Control API took too long to answer.",
  UNAUTHENTICATED: "Sign in with a valid control token.",
  AUTH_NOT_CONFIGURED: "The Control API has no valid CONTROL_API_TOKEN configured, so it refuses everyone.",
  ROLE_NOT_ALLOWED: "Your token's role is not allowed to do this.",
  SERVICE_NOT_CONFIGURED: "The Control API is running, but the service behind this screen is not connected yet.",
  SERVICE_DATA_INVALID: "The Control API got data from its services that breaks the contract.",
  PROVIDER_CHECK_DISAGREES: "The provider's sent check says the opposite. Nothing was changed.",
  PROVIDER_CHECK_REQUIRED: "The provider has not said yet whether this was sent. Nothing was changed.",
  ALREADY_RESOLVED: "This job was already settled the other way.",
  NOT_RECONCILABLE: "This job is not ready to be settled.",
  IDEMPOTENCY_KEY_MISMATCH: "This job changed since you loaded the page. Refresh first.",
  EXPIRED: "This ticket has expired.",
  BODY_TOO_LARGE: "The text is too long to send.",
  VALIDATION_ERROR: "The Control API did not accept the input.",
};

async function errorCode(res: Response): Promise<string | null> {
  const body = (await res.json().catch(() => null)) as { error?: { code?: unknown } } | null;
  return typeof body?.error?.code === "string" ? body.error.code : null;
}

async function send(url: string, method: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  try {
    return await fetch(url, {
      method,
      cache: "no-store",
      headers: body === undefined ? { Accept: "application/json" } : { Accept: "application/json", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    if (timeout.aborted) throw new ApiError("timeout", `No answer within ${TIMEOUT_MS / 1000} seconds.`);
    throw new ApiError("network", "The dashboard server could not be reached.");
  }
}

async function check(res: Response): Promise<void> {
  if (res.ok) return;
  const code = await errorCode(res);
  const kind: ApiErrorKind = res.status === 401 ? "signin" : res.status === 403 ? "forbidden" : res.status === 504 ? "timeout" : "http";
  const text = (code && MESSAGES[code]) ?? `The Control API answered HTTP ${res.status}${code ? ` (${code})` : ""}.`;
  throw new ApiError(kind, text, code);
}

/** Failures that prove a write did nothing. After any other server or network failure its outcome is unknown. */
const NOT_APPLIED = new Set(["SERVICE_NOT_CONFIGURED", "API_URL_NOT_SET"]);

async function call<T>(path: string, parse: Parser<T>, init: { body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const write = init.body !== undefined;
  let refused = false;
  try {
    const res = await send(`${PREFIX}${path}`, write ? "POST" : "GET", init.body, init.signal);
    refused = res.status >= 400 && res.status < 500;
    await check(res);
    const json: unknown = await res.json().catch((err) => {
      if (err instanceof SyntaxError) throw new ApiError("contract", "The Control API did not answer with valid JSON.");
      throw err;
    });
    return parse(json, "");
  } catch (err) {
    if (init.signal?.aborted) throw err;
    const known = err instanceof ApiError ? err
      : err instanceof ContractError ? new ApiError("contract", err.message)
        : new ApiError("network", "The connection broke while reading the answer.");
    if (!write || refused || NOT_APPLIED.has(known.code ?? "")) throw known;
    throw new ApiError(known.kind, `${known.message} The change may or may not have been applied. Refresh before trying again.`, known.code);
  }
}

const id = encodeURIComponent;

export const controlApi = {
  overview: (signal?: AbortSignal) => call("/overview", c.overview, { signal }),
  setKillSwitch: (body: c.KillSwitchBody) => call("/kill-switch", c.killSwitchResult, { body }),
  gates: (signal?: AbortSignal) => call("/gates", c.gates, { signal }),
  setChannelPause: (channel: string, body: c.PauseBody) => call(`/channels/${id(channel)}/pause`, c.pauseResult, { body }),
  reconciliation: (signal?: AbortSignal) => call("/reconciliation", c.reconciliation, { signal }),
  resolve: (jobId: string, body: c.ResolveBody) => call(`/reconciliation/${id(jobId)}/resolve`, c.resolveResult, { body }),
  approvals: (signal?: AbortSignal) => call("/approvals", c.approvals, { signal }),
  approvalAction: (ticketId: string, body: c.ApprovalBody) => call(`/approvals/${id(ticketId)}/action`, c.approvalResult, { body }),
  channels: (signal?: AbortSignal) => call("/channels", c.channels, { signal }),
  startOnboarding: (body: c.OnboardingBody) => call("/onboarding/start", c.onboardingResult, { body }),
  ops: (signal?: AbortSignal) => call("/ops", c.ops, { signal }),
};

export const session = {
  signIn: async (token: string) => check(await send("/session", "POST", { token })),
  signOut: async () => check(await send("/session", "DELETE", undefined)),
};
