import type { ButtonHTMLAttributes, ReactNode } from "react";
import { NOT_REPORTED, shortHash } from "@/lib/format";
import type { Tone } from "@/lib/rules";

const TONE_TEXT: Record<Tone, string> = { good: "text-good", warn: "text-warn", bad: "text-alert", neutral: "text-muted" };

/** Status is always written out; colour only supports the words. */
export function Status({ tone, children, testId }: { tone: Tone; children: ReactNode; testId?: string }) {
  return <span className={`font-semibold ${TONE_TEXT[tone]}`} data-testid={testId}>{children}</span>;
}

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "danger" | "quiet"; testId?: string };
export function Button({ variant = "quiet", testId, className = "", ...rest }: ButtonProps) {
  const look = {
    primary: "bg-action text-white hover:bg-action-deep",
    danger: "bg-alert text-white hover:bg-alert-deep",
    quiet: "border border-control bg-white text-ink hover:bg-canvas",
  }[variant];
  return (
    <button
      type="button"
      data-testid={testId}
      className={`inline-flex min-h-11 items-center justify-center whitespace-nowrap rounded-full px-5 text-[14px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 md:min-h-9 ${look} ${className}`}
      {...rest}
    />
  );
}

export function Panel({ title, note, action, children, testId, className = "" }: {
  title: string; note?: ReactNode; action?: ReactNode; children: ReactNode; testId?: string; className?: string;
}) {
  return (
    <section aria-label={title} data-testid={testId} className={`min-w-0 rounded-[18px] border border-line bg-white p-5 shadow-[0_1px_3px_rgb(0_0_0/0.04)] md:p-7 ${className}`}>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[19px] font-semibold tracking-tight">{title}</h2>
          {note ? <p className="mt-1 max-w-[65ch] text-[14px] text-muted">{note}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

export function Empty({ children, testId }: { children: ReactNode; testId?: string }) {
  return <p className="py-3 text-muted" data-testid={testId}>{children}</p>;
}

export function Facts({ rows }: { rows: Array<{ label: string; value: ReactNode; testId?: string }> }) {
  return (
    <dl className="divide-y divide-line">
      {rows.map((r) => (
        <div key={r.label} className="flex items-baseline justify-between gap-6 py-2.5 text-[14px]">
          <dt className="min-w-0 text-muted">{r.label}</dt>
          <dd className="max-w-[55%] shrink-0 text-right tabular-nums [overflow-wrap:anywhere]" data-testid={r.testId}>{r.value ?? NOT_REPORTED}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Horizontal gauge. An unknown value draws no fill at all, so it can never look like zero use. */
export function Meter({ label, percent, tone, marks = [], testId }: {
  label: string; percent: number | null; tone: Tone; marks?: readonly { at: number; label: string }[]; testId?: string;
}) {
  const fill = { good: "bg-action", warn: "bg-warn", bad: "bg-alert", neutral: "bg-control" }[tone];
  const width = percent === null ? 0 : Math.min(100, Math.max(0, percent));
  return (
    <div data-testid={testId}>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={width}
        aria-valuetext={percent === null ? NOT_REPORTED : `${percent.toFixed(1)} percent`}
        className="relative h-2.5 rounded-full bg-line"
      >
        <div className={`h-full rounded-full ${fill}`} style={{ width: `${width}%` }} />
        {marks.map((m) => <span key={m.at} className="absolute -bottom-1 -top-1 w-px bg-ink" style={{ left: `${m.at}%` }} />)}
      </div>
      {marks.length > 0 ? (
        <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-[13px] tabular-nums text-muted">
          {marks.map((m) => <li key={m.at}>{m.at}% {m.label}</li>)}
        </ul>
      ) : null}
    </div>
  );
}

export type Column<T> = { label: string; cell: (row: T) => ReactNode };
export function DataTable<T>({ caption, columns, rows, rowKey, rowTestId, empty, testId }: {
  caption: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string | number;
  rowTestId?: (row: T) => string; empty: string; testId?: string;
}) {
  if (rows.length === 0) return <Empty testId={testId ? `${testId}-empty` : undefined}>{empty}</Empty>;
  return (
    <table role="table" className="stack-table w-full border-collapse text-left text-[14px] tabular-nums" data-testid={testId}>
      <caption className="sr-only">{caption}</caption>
      <thead role="rowgroup">
        <tr role="row">
          {columns.map((c) => <th role="columnheader" key={c.label} scope="col" className="pb-2.5 pr-5 font-medium text-muted last:pr-0">{c.label}</th>)}
        </tr>
      </thead>
      <tbody role="rowgroup">
        {rows.map((row) => (
          <tr role="row" key={rowKey(row)} data-testid={rowTestId?.(row)}>
            {columns.map((c) => (
              <td role="cell" key={c.label} data-label={c.label} className="align-top md:border-t md:border-line md:py-3 md:pr-5 md:[overflow-wrap:anywhere] md:last:pr-0">
                <span className="min-w-0">{c.cell(row)}</span>
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Code({ children }: { children: ReactNode }) {
  return <code className="font-mono text-[13px] [overflow-wrap:anywhere]">{children}</code>;
}
export function Hash({ value }: { value: string | null }) {
  return value === null ? <>{NOT_REPORTED}</> : <code className="font-mono text-[13px]" title={value}>{shortHash(value)}</code>;
}
