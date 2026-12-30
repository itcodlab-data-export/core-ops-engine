export const NOT_REPORTED = "Not reported";

const number = new Intl.NumberFormat("en-IN", { maximumFractionDigits: 1 });
const stamp = new Intl.DateTimeFormat("en-IN", {
  day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit",
  hour12: false, timeZone: "Asia/Kolkata",
});
const clock = new Intl.DateTimeFormat("en-IN", {
  hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false, timeZone: "Asia/Kolkata",
});

export const fmtNumber = (v: number | null): string => (v === null ? NOT_REPORTED : number.format(v));

const at = (v: string | null, f: Intl.DateTimeFormat): string => {
  if (v === null) return NOT_REPORTED;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? "Invalid time" : `${f.format(d)} IST`;
};
export const fmtTime = (v: string | null): string => at(v, stamp);
export const fmtClock = (v: string | null): string => at(v, clock);

export function fmtDuration(ms: number | null): string {
  if (ms === null) return NOT_REPORTED;
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} m ${String(s % 60).padStart(2, "0")} s`;
  return `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, "0")} m`;
}

export const shortHash = (v: string | null): string => (v === null ? NOT_REPORTED : v.length > 12 ? `${v.slice(0, 12)}…` : v);

/** SOFT_STOP -> "Soft stop" */
export const humanize = (v: string): string => {
  const t = v.replace(/[_-]+/g, " ").trim().toLowerCase();
  return t.charAt(0).toUpperCase() + t.slice(1);
};
