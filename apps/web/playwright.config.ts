import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  forbidOnly: !!process.env.CI,
  reporter: "list",
  timeout: 120_000,
  use: { baseURL: "http://127.0.0.1:4173", trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      // Fresh e2e database, vuln-lab, worker and API (scripts/e2e-backend.sh).
      command: "../../scripts/e2e-backend.sh",
      url: "http://127.0.0.1:8787/healthz",
      reuseExistingServer: false,
      timeout: 600_000,
      stdout: "pipe",
    },
    {
      command: "pnpm build && pnpm preview",
      url: "http://127.0.0.1:4173",
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
      env: { SEALANT_API: "http://127.0.0.1:8787" },
    },
  ],
});
