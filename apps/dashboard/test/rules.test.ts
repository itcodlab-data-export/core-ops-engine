import { describe, expect, it } from "vitest";
import { fmtDuration, fmtNumber, fmtTime, humanize } from "@/lib/format";
import { cuMarks, cuUsage, eacStatus, isExpired, settleOptions } from "@/lib/rules";

describe("fail-closed rules", () => {
  const neon = { used_cu_hours: 78, budget_cu_hours: 100, cu_percent: 78, tier: "THROTTLE" as const, tier_thresholds_percent: [75, 85, 95] };
  it("follows the API's tier and says when usage is unknown", () => {
    expect(cuUsage(neon)).toEqual({ tone: "warn", note: "Claim batches halved" });
    expect(cuUsage({ ...neon, used_cu_hours: null, cu_percent: null, tier: "HARD_STOP" })).toEqual({ tone: "bad", note: "Usage not reported. Everything on hold" });
    expect(cuMarks([75, 85, 95]).map((m) => m.at)).toEqual([75, 85, 95]);
  });
  it("treats unknown and stale EAC as a hold", () => {
    const eac = { watermark_lag_ms: 120000, max_lag_ms: 120000, stale: false, daily_quota_percent: 1 };
    expect(eacStatus(eac).tone).toBe("good");
    for (const bad of [{ stale: true }, { watermark_lag_ms: null }, { watermark_lag_ms: 120001 }]) expect(eacStatus({ ...eac, ...bad }).tone).toBe("bad");
  });
  it("never offers to settle a job that is not ready", () => {
    const item = { job_id: "j", idempotency_key: "k", branch: "b", channel: "mail", since: "", state: "UNKNOWN" as const, provider_check: "SENT" as const };
    expect(settleOptions(item)).toEqual({ confirm: false, abort: false });
  });
  it("expires at the exact deadline and on unreadable dates", () => {
    expect(isExpired("2026-01-01T00:00:00Z", Date.parse("2026-01-01T00:00:00Z"))).toBe(true);
    expect(isExpired("2026-01-01T00:00:01Z", Date.parse("2026-01-01T00:00:00Z"))).toBe(false);
    expect(isExpired("soon", 0)).toBe(true);
  });
});

describe("formatting", () => {
  it("keeps null distinct from zero", () => { expect(fmtNumber(null)).toBe("Not reported"); expect(fmtNumber(0)).toBe("0"); });
  it("formats durations", () => { expect([fmtDuration(450), fmtDuration(41200), fmtDuration(125000), fmtDuration(3720000)]).toEqual(["450 ms", "41 s", "2 m 05 s", "1 h 02 m"]); });
  it("shows Indian time and flags bad input", () => { expect(fmtTime("2026-12-31T00:00:00Z")).toContain("05:30:00 IST"); expect(fmtTime("x")).toBe("Invalid time"); });
  it("makes codes readable", () => expect(humanize("SOFT_STOP")).toBe("Soft stop"));
});
