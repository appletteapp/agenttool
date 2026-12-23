import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { stubTurnstile } from "./turnstile";
import { totp } from "./totp";

// vuln-lab hosts only (fixtures/vuln-lab, base port 4101). Never a real site.
const VULN = "https://express.vuln-lab.test:4111/";
const VERIFY_HOST = "verify.vuln-lab.test";
const VERIFY_ADMIN = "http://127.0.0.1:4114/__lab/token";
const PASSWORD = "a long unbreached phrase";

function asClient(ip: string) {
  test.use({ extraHTTPHeaders: { "x-forwarded-for": ip } });
}

/** The link in the newest outbox mail to `to` (vuln-lab mode keeps mail there). */
async function mailedLink(request: APIRequestContext, to: string): Promise<string> {
  for (let i = 0; i < 20; i++) {
    const r = await request.get(`/api/dev/outbox?to=${encodeURIComponent(to)}`);
    const mail = (await r.json()) as { text_body: string } | null;
    const link = mail?.text_body.match(/https?:\/\/\S+#\S+/)?.[0];
    if (link) return new URL(link).pathname + new URL(link).hash;
    await new Promise((res) => setTimeout(res, 250));
  }
  throw new Error(`no mail to ${to}`);
}

async function signUp(page: Page, email: string): Promise<void> {
  await page.goto("/signup");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Check your email" })).toBeVisible();
  await page.goto(await mailedLink(page.request, email));
  await expect(page).toHaveURL(/\/app$/);
}

const unique = (tag: string) => `${tag}-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`;

test.describe("accounts", () => {
  asClient("198.51.100.90");

  test("a guest's scans move into the new account on sign-up", async ({ page }) => {
    await stubTurnstile(page);
    await page.goto("/");
    await expect(page.getByTestId("turnstile")).toHaveText("Browser check passed");
    await page.getByLabel("Site address").fill(VULN);
    await page.getByRole("button", { name: "Scan site" }).click();
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
    const scanId = page.url().split("/").pop() ?? "";
    await expect(page.getByTestId("grade")).toHaveText("F", { timeout: 60_000 });
    await expect(page.getByTestId("save-bar")).toBeVisible();

    await page.getByRole("link", { name: "Save this report" }).click();
    await signUp(page, unique("claim"));
    await page.getByRole("link", { name: "Scans", exact: true }).click();
    await expect(page.getByRole("link", { name: VULN })).toBeVisible();
    await page.goto(`/app/scans/${scanId}`);
    await expect(page.getByTestId("grade")).toHaveText("F");
    await expect(page.getByTestId("save-bar")).toHaveCount(0);
  });

  test("two-factor sign-in with an authenticator code", async ({ page }) => {
    const email = unique("totp");
    await signUp(page, email);
    await page.getByRole("link", { name: "Settings", exact: true }).click();
    await page.getByRole("button", { name: "Set up two-factor authentication" }).click();
    const key = (await page.getByTestId("setup-key").textContent()) ?? "";
    await page.getByLabel("Code from the app").fill(totp(key));
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByTestId("recovery-codes")).toBeVisible();

    await page.getByRole("button", { name: "Sign out" }).click();
    await page.goto("/signin");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/auth\/2fa$/);
    // The setup code's time step was used; wait for the next one.
    const next = Date.now() + (30_000 - (Date.now() % 30_000)) + 500;
    await page.waitForTimeout(next - Date.now());
    await page.getByLabel("Code from your authenticator app").fill(totp(key));
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page).toHaveURL(/\/app$/);
  });

  test("verify a domain with a file, then Check now", async ({ page }) => {
    await signUp(page, unique("verify"));
    await page.getByRole("link", { name: "Sites", exact: true }).click();
    await page.getByLabel("Domain", { exact: true }).fill(VERIFY_HOST);
    await page.getByLabel("File on the site").check();
    await page.getByRole("button", { name: "Add domain" }).click();
    const row = page.getByTestId(`domain-${VERIFY_HOST}`);
    await expect(row).toContainText("Not verified");
    const token = ((await row.locator("code").first().textContent()) ?? "").trim();
    expect(token).toMatch(/^[0-9a-f]{32}$/);

    // Before publishing: the check fails with a reason.
    await row.getByRole("button", { name: "Check now" }).click();
    await expect(row).toContainText("doesn't contain the token", { timeout: 30_000 });
    // Publish the token on the lab site, then check again.
    const set = await page.request.post(VERIFY_ADMIN, { data: { token, method: "file" } });
    expect(set.status()).toBe(204);
    await page.waitForTimeout(61_000); // "Check now" is limited to once a minute per domain
    await row.getByRole("button", { name: "Check now" }).click();
    await expect(row).toContainText("Verified", { timeout: 30_000 });
  });
});

test.describe("AI settings", () => {
  asClient("198.51.100.62");

  test("a saved key shows only its last four characters", async ({ page }) => {
    await stubTurnstile(page);
    await signUp(page, unique("ai"));
    await page.goto("/app/settings");
    const ai = page.getByTestId("ai-settings");
    await expect(ai).toContainText("No AI is set up");
    await ai.getByLabel("API key").fill("sk-ant-e2e-not-a-real-key-9z8y");
    await ai.getByRole("button", { name: "Save key" }).click();
    await expect(page.getByTestId("ai-key-9z8y")).toBeVisible();
    expect(await page.content()).not.toContain("sk-ant-e2e-not-a-real-key");
    await expect(ai).toContainText("recommended Claude models");
  });
});
