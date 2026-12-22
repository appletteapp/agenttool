import { expect, test, type Page } from "@playwright/test";
import { stubTurnstile } from "./turnstile";

// vuln-lab hosts (fixtures/vuln-lab, base port 4101). Never a real site.
const VULN = "https://express.vuln-lab.test:4111/";
const CLEAN = "https://express-clean.vuln-lab.test:4112/";

/** Each test is its own "network": the API trusts X-Forwarded-For from the preview proxy. */
function asClient(ip: string) {
  test.use({ extraHTTPHeaders: { "x-forwarded-for": ip } });
}

async function startScan(page: Page, url: string) {
  await page.goto("/");
  await expect(page.getByTestId("turnstile")).toHaveText("Browser check passed");
  await page.getByLabel("Site address").fill(url);
  await page.getByRole("button", { name: "Scan site" }).click();
}

test.describe("guest quick check", () => {
  asClient("198.51.100.10");

  test("scans the vulnerable Express fixture in under 60 seconds and reports what's planted", async ({ page }) => {
    await stubTurnstile(page);
    const started = Date.now();
    await startScan(page, VULN);
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
    await expect(page.getByTestId("grade")).toHaveText("F", { timeout: 60_000 });
    expect(Date.now() - started).toBeLessThan(60_000);

    for (const title of [
      "Public environment file: /.env",
      "Public Git repository: /.git/HEAD",
      "TLS certificate isn't trusted by browsers",
      "TLS certificate is for a different name",
      "Any website can read logged-in responses (CORS)",
      "No Content-Security-Policy header",
      "Plain HTTP isn't redirected to HTTPS",
      "No SPF record",
    ]) {
      await expect(page.getByRole("button", { name: title })).toBeVisible();
    }

    await page.getByRole("button", { name: "Public environment file: /.env" }).click();
    const detail = page.getByRole("article", { name: "Finding details" });
    await expect(detail).toContainText("[Contents hidden. Verify ownership to see them.]");
    // Nothing from the planted .env reaches the browser.
    expect(await page.content()).not.toContain("sk_live_");
  });

  test("refuses a private address with a clear message", async ({ page }) => {
    await stubTurnstile(page);
    await startScan(page, "http://169.254.169.254/latest/meta-data/");
    await expect(page.getByText("That address points to a private network.")).toBeVisible();
    await expect(page).toHaveURL("/");
  });
});

test.describe("guest limits", () => {
  asClient("198.51.100.11");

  test("a guest's fourth scan in a day is refused with a clear message", async ({ page, context }) => {
    await stubTurnstile(page);
    let sessions = 0;
    page.on("request", (r) => {
      if (r.url().endsWith("/api/guest/session")) sessions += 1;
    });
    for (let i = 0; i < 3; i++) {
      await startScan(page, CLEAN);
      await expect(page).toHaveURL(/\/scans\//);
    }
    // One session for all three: the cookie persisted, so the per-session limit is what refuses next.
    expect(sessions).toBe(1);
    const cookie = (await context.cookies()).find((c) => c.name === "__Host-sealant_guest");
    expect(cookie).toMatchObject({ httpOnly: true, secure: true, sameSite: "Lax" });

    await startScan(page, CLEAN);
    await expect(
      page.getByText("You've used today's 3 free scans. Create a free account for more, or come back tomorrow."),
    ).toBeVisible();
    await expect(page).toHaveURL("/");
  });
});

test.describe("live scan", () => {
  asClient("198.51.100.12");

  test("streams progress and can be cancelled", async ({ page }) => {
    await stubTurnstile(page);
    await startScan(page, VULN);
    await expect(page.getByRole("list", { name: "Scan stages" })).toBeVisible();
    await expect(page.getByRole("heading", { name: /Found so far \([1-9]/ })).toBeVisible({ timeout: 30_000 });
    await page.getByRole("button", { name: "Cancel scan" }).click();
    await expect(page.getByText("Scan cancelled. Nothing more was sent to the site.")).toBeVisible();
  });
});
