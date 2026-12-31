/** Pure decision helpers behind the screens. Unknown or stale input always lands on the unsafe side. */
import type { Gates, Overview, QueueItem } from "./contract";

export type Tone = "good" | "warn" | "bad" | "neutral";

export const CU_LABELS = ["Throttle", "Soft stop", "Hard stop"] as const;
export const cuMarks = (thresholds: number[]) => CU_LABELS.flatMap((label, i) => (thresholds[i] === undefined ? [] : [{ at: thresholds[i], label }]));

export function cuUsage(neon: Overview["neon"]): { tone: Tone; note: string } {
  const notes = {
    NORMAL: "Full claim batches",
    THROTTLE: "Claim batches halved",
    SOFT_STOP: "No new claims, inbound and reconciliation only",
    HARD_STOP: "Everything on hold",
  };
  const tone: Tone = neon.tier === "NORMAL" ? "good" : neon.tier === "THROTTLE" ? "warn" : "bad";
  return { tone, note: neon.cu_percent === null ? `Usage not reported. ${notes[neon.tier]}` : notes[neon.tier] };
}

export function eacStatus(eac: Overview["eac"]): { tone: Tone; label: string } {
  if (eac.watermark_lag_ms === null) return { tone: "bad", label: "Lag unknown, sends hold" };
  if (eac.stale || eac.watermark_lag_ms > eac.max_lag_ms) return { tone: "bad", label: "Stale, sends hold" };
  return { tone: "good", label: "In sync" };
}

/** The API settles a job only when the provider's own check agrees, so only that action is offered. */
export function settleOptions(item: QueueItem): { confirm: boolean; abort: boolean } {
  const ready = item.state === "RECONCILIATION_REQUIRED";
  return { confirm: ready && item.provider_check === "SENT", abort: ready && item.provider_check === "NOT_SENT" };
}

export const isExpired = (iso: string, now: number): boolean => {
  const t = Date.parse(iso);
  return Number.isNaN(t) || now >= t;
};

/** Layer filter on the Gates screen. Anything unknown in the address means no filter, so no layer is hidden by accident. */
export const LAYER_FILTERS = ["all", "enforced", "declined"] as const;
export type LayerFilter = (typeof LAYER_FILTERS)[number];
export const parseLayerFilter = (search: string): LayerFilter =>
  LAYER_FILTERS.find((f) => f === new URLSearchParams(search).get("layers")) ?? "all";

type Layer = Gates["gates"][number]["layers"][number];
export const matchesFilter = (layer: Layer, filter: LayerFilter): boolean =>
  filter === "all" || (layer.status === "PROTECTIVE") === (filter === "enforced");
