/** Static design gate: fails when a banned colour, icon, animation, poller, name or fake data appears in src/. */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

type Rule = { id: string; pattern: RegExp };

/** Personal names are never written in this public repo: pass them at run time (DESIGN_DENY_NAMES="a,b"). */
export function denyNamesFromEnv(env: Record<string, string | undefined> = process.env): string[] {
  return (env.DESIGN_DENY_NAMES ?? "").split(",").map((n) => n.trim()).filter(Boolean);
}

export function nameRules(names: ReadonlyArray<string>): Rule[] {
  return names.map((n) => ({
    id: "personal-name",
    pattern: new RegExp(`\\b${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s*")}\\w*`, "i"),
  }));
}

export const BASE_RULES: ReadonlyArray<Rule> = [
  { id: "banned-animation", pattern: /animate-(?:ping|pulse|bounce)|@keyframes\s+(?:ping|pulse)/i },
  { id: "banned-color", pattern: /#(?:FAF9F6|F5F4EF|D97757|CC785C)(?:[0-9a-f]{2})?\b/i },
  { id: "banned-color", pattern: /\b(?:rgba?\(\s*)?(?:250[,\s]+249[,\s]+246|245[,\s]+244[,\s]+239|217[,\s]+119[,\s]+87|204[,\s]+120[,\s]+92)\b/ },
  { id: "banned-color", pattern: /\b(?:bg|text|border|from|via|to)-(?:amber|orange|stone)-\d{2,3}\b|\bterracotta\b/i },
  { id: "banned-icon", pattern: /\b(?:Sparkles?|Wand2?|WandSparkles)(?:Icon)?\b/ },
  { id: "background-polling", pattern: /\b(?:setInterval|setTimeout|refetchInterval|refreshInterval)\b/ },
  { id: "fake-data", pattern: /\b(?:mock|fixtures?|faker|lorem|dummy|sample|placeholder)(?:Data|Rows|Items)?\b|john\.?\s?doe|@example\./i },
];

export const RULES: ReadonlyArray<Rule> = [...BASE_RULES, ...nameRules(denyNamesFromEnv())];

export type Finding = { file: string; line: number; rule: string; text: string };

export function scanText(file: string, text: string, rules: ReadonlyArray<Rule> = RULES): Finding[] {
  return text.split("\n").flatMap((content, i) =>
    rules.filter((r) => r.pattern.test(content)).map((r) => ({ file, line: i + 1, rule: r.id, text: content.trim().slice(0, 120) })),
  );
}

export function scanDir(dir: string): { files: number; findings: Finding[] } {
  const files = readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && /\.(?:tsx?|jsx?|mjs|css|svg|html|json|md)$/.test(e.name))
    .map((e) => join(e.parentPath, e.name));
  return { files: files.length, findings: files.flatMap((f) => scanText(relative(dir, f), readFileSync(f, "utf8"))) };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { files, findings } = scanDir(fileURLToPath(new URL("../src", import.meta.url)));
  for (const f of findings) console.error(`${f.file}:${f.line} [${f.rule}] ${f.text}`);
  console.log(`anti-slop: ${findings.length === 0 && files > 0 ? "OK" : "FAIL"} (${files} files, ${findings.length} findings)`);
  process.exit(findings.length === 0 && files > 0 ? 0 : 1);
}
