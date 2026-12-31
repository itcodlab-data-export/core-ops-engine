// `npm run deploy` would deploy the unguarded entry, so it is blocked (C3-WAVE-2 deploy guard).
// Deploy only with: node scripts/render-deploy-config.mjs (KV_NAMESPACE_ID set), then the preflight in
// core_os/kv_deploy_guard/deploy_preflight.py says GO, then: npx wrangler deploy -c dist/wrangler.deploy.json
console.error("npm run deploy is blocked: render the guarded config and run the preflight first (see the comment in this file).");
process.exit(1);
