"use client";
import { useCallback, useEffect, useRef, useState } from "react";

export type Resource<T> = {
  data: T | null;
  error: Error | null;
  loading: boolean;
  loadedAt: string | null;
  reload: () => Promise<void>;
};

/** Loads once on mount, then only when reload() is called. A failed reload keeps the last data and its time. */
export function useResource<T>(load: (signal: AbortSignal) => Promise<T>): Resource<T> {
  const [state, setState] = useState<Omit<Resource<T>, "reload">>({ data: null, error: null, loading: true, loadedAt: null });
  const active = useRef<AbortController | null>(null);

  const reload = useCallback(async () => {
    active.current?.abort();
    const ctl = new AbortController();
    active.current = ctl;
    setState((s) => ({ ...s, loading: true }));
    try {
      const data = await load(ctl.signal);
      if (!ctl.signal.aborted) setState({ data, error: null, loading: false, loadedAt: new Date().toISOString() });
    } catch (err) {
      if (ctl.signal.aborted) return;
      setState((s) => ({ ...s, error: err instanceof Error ? err : new Error("Unknown error"), loading: false }));
    }
  }, [load]);

  useEffect(() => {
    void reload();
    return () => active.current?.abort();
  }, [reload]);

  return { ...state, reload };
}
