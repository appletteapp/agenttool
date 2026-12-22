import { expect, test } from "@playwright/test";

const TOKENS = ["Limestone", "Harbor ink", "Deep harbor", "Gauge steel", "Sealant teal", "Tag red", "Tag amber", "Tag green"];
const TAGS = ["Critical", "High", "Medium", "Low", "Info", "Fixed"];
const PANELS = ["Brand tokens", "Theme tokens", "Type", "Radii", "Tags", "Buttons", "Inputs", "Dialog", "Rail"];

for (const theme of ["light", "dark"] as const) {
  test(`/design-system shows every token and component in ${theme}`, async ({ page }) => {
    await page.goto("/design-system");
    const specimen = page.getByTestId(`specimen-${theme}`);
    await expect(specimen).toHaveAttribute("data-theme", theme);

    for (const name of PANELS) await expect(specimen.getByRole("heading", { name, exact: true })).toBeVisible();
    for (const name of TOKENS) await expect(specimen.getByText(name, { exact: true })).toBeVisible();
    for (const word of TAGS) await expect(specimen.getByText(word, { exact: true })).toBeVisible();
    await expect(specimen.getByRole("button", { name: "Scan site" })).toBeVisible();
    await expect(specimen.getByLabel("Site address").first()).toBeVisible();
    await expect(specimen.getByRole("navigation", { name: "Main" })).toHaveCount(2);

    // The page background really differs between the two specimens.
    const bg = await specimen.evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(bg).toBe(theme === "light" ? "rgb(230, 233, 227)" : "rgb(18, 38, 43)");

    await specimen.getByRole("button", { name: "Open dialog" }).click();
    await expect(page.getByRole("dialog", { name: "Run SQL injection probes?" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });
}

test("theme switch sets the page theme and survives a reload", async ({ page }) => {
  await page.goto("/design-system");
  await page.getByRole("button", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Light" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});

test("no horizontal scroll at phone width", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/design-system");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});
