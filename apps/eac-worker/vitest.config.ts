import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

export default defineWorkersConfig({
  test: {
    poolOptions: {
      workers: {
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          bindings: {
            EAC_SYNC_TOKEN: "test-sync-token-0123456789",
            EAC_REVALIDATE_TOKEN: "test-reval-token-0123456789",
            MAX_LAG_MS: "120000",
            EAC_ATTEST_KEY: "test-attest-key-0123456789abcdef01234",
            EAC_ATTEST_KID: "k1",
          },
        },
      },
    },
  },
});
