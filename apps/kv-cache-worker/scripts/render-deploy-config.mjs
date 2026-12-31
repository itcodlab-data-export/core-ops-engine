// KV_NAMESPACE_ID=<id> node scripts/render-deploy-config.mjs && npx wrangler deploy -c dist/wrangler.deploy.json
// Writes to dist/ (git-ignored). Exits 1 and writes nothing if the config is not safe. Needs Node >= 22.18.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { renderDeployConfig } from "../src/deploy-config.ts";

const at = (path) => fileURLToPath(new URL(`../${path}`, import.meta.url));
const out = at("dist/wrangler.deploy.json");
rmSync(out, { force: true }); // a stale file from an earlier run must never be deployed by mistake
try {
  const config = renderDeployConfig(readFileSync(at("wrangler.hardened.json"), "utf8"), process.env.KV_NAMESPACE_ID);
  mkdirSync(at("dist"), { recursive: true });
  writeFileSync(out, `${JSON.stringify({ ...config, main: `../${config.main}` }, null, 2)}\n`);
  console.log("ok: dist/wrangler.deploy.json");
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
