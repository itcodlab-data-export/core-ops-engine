"use client";
import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { Button } from "./ui";

/**
 * Confirmation for every write. Uses the native modal dialog (focus trap and Escape built in).
 * Mount it only while open. It cannot be dismissed or submitted twice while a request is running.
 */
export function ActionDialog({ title, children, confirmLabel, danger = false, phrase, ready = true, onConfirm, onClose, testId }: {
  title: string; children: ReactNode; confirmLabel: string; danger?: boolean;
  /** Word the operator must type before the button unlocks. */
  phrase?: string;
  ready?: boolean; onConfirm: () => Promise<void>; onClose: () => void; testId: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const running = useRef(false);
  const titleId = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [typed, setTyped] = useState("");

  useEffect(() => {
    const el = ref.current;
    if (el && !el.open) el.showModal();
    return () => el?.close();
  }, []);

  const allowed = ready && !busy && (phrase === undefined || typed === phrase);

  async function submit() {
    if (!allowed || running.current) return;
    running.current = true;
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The action failed.");
    } finally {
      running.current = false;
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      data-testid={testId}
      onCancel={(e) => { e.preventDefault(); if (!busy) onClose(); }}
      className="m-auto max-h-[calc(100dvh-32px)] w-[calc(100%-32px)] max-w-[480px] overflow-y-auto rounded-[20px] border border-line bg-white p-6 text-ink md:p-8"
    >
      <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <h2 id={titleId} className="text-[22px] font-semibold tracking-tight">{title}</h2>
        <div className="mt-3 space-y-4">{children}</div>
        {phrase !== undefined ? (
          <div className="mt-4">
            <Field label={`Type ${phrase} to continue`} value={typed} onChange={setTyped} testId={`${testId}-phrase`} />
          </div>
        ) : null}
        {error ? <p role="alert" className="mt-4 text-[14px] text-alert [overflow-wrap:anywhere]" data-testid={`${testId}-error`}>{error}</p> : null}
        <div className="mt-6 flex flex-wrap justify-end gap-3">
          <Button onClick={onClose} disabled={busy} testId={`${testId}-cancel`}>Cancel</Button>
          <Button type="submit" variant={danger ? "danger" : "primary"} disabled={!allowed} testId={`${testId}-confirm`}>
            {busy ? "Working" : confirmLabel}
          </Button>
        </div>
      </form>
    </dialog>
  );
}

const CONTROL = "mt-1.5 block min-h-11 w-full rounded-[10px] border border-control bg-white px-3 text-[16px]";

export function Field({ label, hint, value, onChange, testId, type = "text" }: {
  label: string; hint?: string; value: string; onChange: (v: string) => void; testId: string; type?: "text" | "password";
}) {
  const hintId = useId();
  return (
    <div>
      <label className="block text-[14px] font-medium">
        {label}
        <input type={type} className={CONTROL} value={value} onChange={(e) => onChange(e.target.value)} autoComplete={type === "password" ? "current-password" : "off"} spellCheck={false}
          maxLength={type === "password" ? 512 : 500} aria-describedby={hint ? hintId : undefined} data-testid={testId} />
      </label>
      {hint ? <p id={hintId} className="mt-1 text-[13px] text-muted">{hint}</p> : null}
    </div>
  );
}

export function Select({ label, value, onChange, options, testId }: {
  label: string; value: string; onChange: (v: string) => void; options: string[]; testId: string;
}) {
  return (
    <label className="block text-[14px] font-medium">
      {label}
      <select className={CONTROL} value={value} onChange={(e) => onChange(e.target.value)} data-testid={testId}>
        <option value="">Choose</option>
        {options.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    </label>
  );
}
