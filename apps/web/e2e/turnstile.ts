import type { Page } from "@playwright/test";

/** Cloudflare's dummy token, which the API accepts in vuln-lab mode. */
export const DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX";

/** Serves a stand-in for Turnstile's api.js so tests never call Cloudflare. */
export async function stubTurnstile(page: Page): Promise<void> {
  await page.route("https://challenges.cloudflare.com/**", (route) =>
    route.fulfill({
      contentType: "text/javascript",
      body: `window.turnstile = {
        render(el, opts) { el.textContent = "Browser check passed"; setTimeout(() => opts.callback(${JSON.stringify(DUMMY_TOKEN)}), 10); return "w1"; },
        reset() {}, remove() {}
      };`,
    }),
  );
}
