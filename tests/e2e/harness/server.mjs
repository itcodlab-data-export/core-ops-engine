// Starts the real stack for live/: the C2 Control API (live/serve_api.py) and the built C4 dashboard.
//   E2E_API_DIR        checkout that holds api/ and tests/api/   (default: this repo)
//   E2E_DASHBOARD_DIR  apps/dashboard, already built with NEXT_PUBLIC_CONTROL_API_URL=http://127.0.0.1:8000
//   E2E_PYTHON         python with api/requirements.txt installed (default: python3)
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const apiDir = process.env.E2E_API_DIR ?? here("../../..");
const webDir = process.env.E2E_DASHBOARD_DIR ?? here("../../../apps/dashboard");

const run = (cmd, args, cwd, env = {}) => spawn(cmd, args, { cwd, stdio: "inherit", env: { ...process.env, ...env } });
const children = [
  run(process.env.E2E_PYTHON ?? "python3", [here("../live/serve_api.py")], apiDir, { PYTHONPATH: apiDir }),
  run(process.execPath, ["node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", "3000"], webDir,
    { NEXT_PUBLIC_CONTROL_API_URL: "http://127.0.0.1:8000", NEXT_TELEMETRY_DISABLED: "1" }),
];
const stop = (code) => { for (const c of children) c.kill(); process.exit(code); };
for (const c of children) c.on("exit", (code) => stop(code ?? 1));
for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => stop(0));
