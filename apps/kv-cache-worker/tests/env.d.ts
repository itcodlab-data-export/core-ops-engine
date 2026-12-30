import type { Env } from "../src/index";

declare module "cloudflare:test" {
  interface ProvidedEnv extends Omit<Env, "UI_CACHE"> {
    UI_CACHE: KVNamespace; // tests seed the cache, so they need the writable type
  }
}
