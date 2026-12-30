import { vi } from "vitest";
import { createState, handle, type State } from "./mock-api.mjs";

export type Call = { method: string; path: string; body: any; init: RequestInit };

/** Routes fetch to the in-memory test API and records every call. */
export function useTestApi(change?: (s: State) => void) {
  const state = createState();
  change?.(state);
  const calls: Call[] = [];
  const override: { next: (() => Response | Promise<Response>) | null } = { next: null };
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const u = new URL(url, "http://dashboard.test");
    const body = init.body ? JSON.parse(init.body as string) : null;
    calls.push({ method: init.method!, path: u.pathname, body, init });
    if (override.next) return override.next();
    const out = handle(state, init.method!, u.pathname, body);
    return new Response(JSON.stringify(out.body), { status: out.status });
  });
  const posts = () => calls.filter((c) => c.method === "POST");
  return { state, calls, posts, override };
}
