import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BASE_RULES, denyNamesFromEnv, nameRules, scanDir, scanText } from "../scripts/anti-slop";

describe("anti-slop scan", () => {
  it("finds nothing in src/", () => {
    const { files, findings } = scanDir(join(import.meta.dirname, "../src"));
    expect(files).toBeGreaterThan(20);
    expect(findings).toEqual([]);
  });
  it.each([
    ['<i className="animate-ping" />', "banned-animation"], ['"animate-pulse"', "banned-animation"],
    ["#FAF9F6", "banned-color"], ["#f5f4ef", "banned-color"], ["#D97757", "banned-color"], ["#cc785c80", "banned-color"], ["rgb(217 119 87)", "banned-color"],
    ['import { Sparkles } from "x"', "banned-icon"], ["<Wand2 />", "banned-icon"],
    ["setInterval(load, 5000)", "background-polling"], ["const mockData = []", "fake-data"],
  ])("catches %s", (text, rule) => expect(scanText("x.tsx", text).map((f) => f.rule)).toContain(rule));
  it("allows the approved palette and brand", () => {
    expect(scanText("x.tsx", "#F5F5F7 #FFFFFF #E5E5EA #0071E3 #E11D48 #38B6FF #FF3131 Core Ops")).toEqual([]);
  });
  it("catches a personal name passed at run time, never one written in the repo", () => {
    const rules = [...BASE_RULES, ...nameRules(denyNamesFromEnv({ DESIGN_DENY_NAMES: " quinn testname , ," }))];
    expect(scanText("x.tsx", "Built by Quinn  Testname", rules).map((f) => f.rule)).toContain("personal-name");
    expect(scanText("x.tsx", "Built by a team", rules)).toEqual([]);
    expect(nameRules(["a.b(c)"]).map((r) => r.pattern.test("by a.b(c)"))).toEqual([true]);
  });
});
