"use client";
import type { ReactNode } from "react";
import { ApiError, session } from "@/lib/control-api";
import { fmtClock } from "@/lib/format";
import type { Resource } from "@/lib/use-resource";
import { SignIn } from "./sign-in";
import { Button } from "./ui";

const TITLES: Record<string, string> = {
  forbidden: "Access refused",
  contract: "Unexpected API response",
  timeout: "Control API too slow",
  network: "No connection",
  http: "Control API error",
};

export function PageFrame<T>({ title, intro, resource, notice, whenDown, children }: {
  title: string; intro: string; resource: Resource<T>; notice?: string | null;
  /** Shown when nothing could be loaded, for controls that must work even then. */
  whenDown?: ReactNode; children: (data: T) => ReactNode;
}) {
  const { data, error, loading, loadedAt, reload } = resource;
  const signedOut = error instanceof ApiError && error.kind === "signin";
  return (
    <main className="mx-auto max-w-[1200px] px-5 pb-20 pt-8 md:px-8 md:pt-12" data-testid="page" aria-busy={loading}>
      <div className="mb-8 flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
        <div className="min-w-0">
          <h1 className="text-[32px] font-semibold leading-tight tracking-[-0.022em] md:text-[40px]" data-testid="page-title">{title}</h1>
          <p className="mt-1.5 max-w-[60ch] text-[17px] text-muted">{intro}</p>
        </div>
        <div className="flex items-center gap-4">
          <span className="text-[13px] tabular-nums text-muted" data-testid="loaded-at">
            {loadedAt ? `Loaded ${fmtClock(loadedAt)}` : "Not loaded yet"}
          </span>
          <Button onClick={() => void reload()} disabled={loading} testId="refresh-button">{loading ? "Loading" : "Refresh"}</Button>
        </div>
      </div>

      <p role="status" className={notice ? "mb-5 font-medium text-good" : "sr-only"} data-testid="action-notice">{notice}</p>

      {signedOut ? <SignIn onDone={reload} /> : null}
      {error && !signedOut ? (
        <div role="alert" className="mb-5 rounded-[18px] border border-alert bg-white p-5 md:px-7" data-testid="error-state">
          <p className="font-semibold text-alert">{TITLES[error instanceof ApiError ? error.kind : ""] ?? "Something went wrong"}</p>
          <p className="mt-1 max-w-[75ch] text-[14px] [overflow-wrap:anywhere]">{error.message}</p>
          {data ? <p className="mt-1 text-[14px] tabular-nums" data-testid="stale-warning">Values below are old, from {fmtClock(loadedAt)}.</p> : null}
        </div>
      ) : null}

      {data && !signedOut ? <div className="space-y-5">{children(data)}</div> : null}
      {!data && error && !signedOut ? whenDown : null}
      {data && !signedOut ? (
        <Button className="mt-10" testId="sign-out" onClick={() => void session.signOut().then(reload, reload)}>Sign out</Button>
      ) : null}
      {!data && loading ? (
        <div className="rounded-[18px] border border-line bg-white p-7 text-muted" data-testid="loading-state">Loading from the Control API</div>
      ) : null}
    </main>
  );
}
