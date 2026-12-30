import { defineConfig } from "@playwright/test";
import { shared } from "./playwright.config";

// Real dashboard + real Control API, nothing mocked in the browser. Start both with `npm run stack` first.
export default defineConfig(shared, { testDir: "./live", workers: 1, fullyParallel: false });
