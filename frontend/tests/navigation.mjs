import assert from "node:assert/strict";
import { join } from "node:path";

const visible = (page, selector) =>
  page.locator(selector).first().waitFor({ timeout: 15000 });
const press = (page, name) =>
  page.getByRole("button", { name, exact: true }).click({ timeout: 12000 });
async function checkPage(page, name) {
  await page.evaluate(() => document.fonts.ready);
  // ResponsiveContainer applies the new chart width after ResizeObserver runs.
  await page.evaluate(() => new Promise((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(resolve)),
  ));
  if (process.env.VERITY_UI_SHOTS) {
    await page.waitForTimeout(320);
    await page.screenshot({
      path: join(process.env.VERITY_UI_SHOTS, name + ".png"),
    });
  }
  const width = await page.evaluate(
    () => document.documentElement.scrollWidth - innerWidth,
  );
  assert(width <= 1, name + " overflows by " + width + "px");
  assert.equal(await page.locator("main .error").count(), 0, name);
}
async function visit(page, path, selector) {
  if (page.viewportSize().width <= 800) await press(page, "Toggle navigation");
  await page
    .locator('aside nav a[href="/workspace' + path + '"]')
    .click({ timeout: 12000 });
  await page.waitForURL((url) => url.pathname === "/workspace" + path, {
    timeout: 12000,
  });
  await visible(page, selector);
}
export async function checkHolder(page, summary) {
  await visible(page, ".identity-card");
  await visible(page, ".plot svg");
  assert.equal(
    await page.locator(".identity-card h3").first().innerText(),
    summary.holder,
  );
  assert.equal(
    await page.locator(".identity-card .badge").first().innerText(),
    summary.credentials[0].verification_status,
  );
  await checkPage(page, "dashboard");
  await page.context().setOffline(true);
  try {
    await press(page, "Refresh");
    await visible(page, "main .error");
    assert.equal(await page.locator(".identity-card").count(), 0);
  } finally {
    await page.context().setOffline(false);
  }
  await press(page, "Retry");
  await visible(page, ".identity-card");
  await press(page, "Collapse sidebar");
  await press(page, "Expand sidebar");
  await visit(page, "/analytics", ".plot svg");
  await page.getByLabel("Sign-in date range").selectOption("30");
  await page.getByText("GraphSAGE", { exact: true }).first().waitFor();
  await checkPage(page, "analytics");
  await visit(page, "/history", ".event");
  await page.locator(".event").first().click();
  await visible(page, ".event-data");
  await checkPage(page, "history");
  await visit(page, "/credentials", ".ledger summary");
  assert.equal(
    await page
      .locator("[data-field=issuance_transaction_hash] dd")
      .first()
      .innerText(),
    summary.credentials[0].issuance_transaction_hash,
  );
  await page.locator(".ledger summary").first().click();
  await visible(page, "[data-field=transaction_hash] dd");
  await checkPage(page, "credential");
  await visit(page, "/suspicious", ".findings,.empty");
  await visit(page, "/connected-applications", ".application-list,.empty");
  await visit(page, "/settings", ".setting-link");
  await checkPage(page, "settings");
  await page.getByText("Authenticator and recovery", { exact: true }).click();
  await page.getByRole("heading", { name: "Security overview" }).waitFor();
  await checkPage(page, "security");
  await visit(page, "", ".identity-card");
  await page.locator("header .theme-toggle").click();
  await visible(page, 'html[data-theme="dark"]');
  await checkPage(page, "dark");
  await page.setViewportSize({ width: 390, height: 844 });
  await checkPage(page, "phone");
  await press(page, "Toggle navigation");
  await page.keyboard.press("Escape");
  await page.locator(".menuopen").waitFor({ state: "detached" });
  await visit(page, "/analytics", ".plot svg");
  await checkPage(page, "phoneAnalytics");
  await page.locator("header .theme-toggle").click();
  await visit(page, "/credentials", ".ledger");
  await checkPage(page, "phoneCredential");
  await page.setViewportSize({ width: 1280, height: 720 });
  await visit(page, "", ".identity-card");
}
export async function checkAdministration(reviewer, origin, device) {
  const page = await reviewer.newPage();
  try {
    await page.addInitScript(
      (id) => localStorage.setItem("verity-device", id),
      device,
    );
    await page.goto(origin + "/workspace");
    await visible(page, ".donut svg");
    await visible(page, ".plot svg");
    assert.equal(await page.locator("aside nav a").count(), 6);
    await checkPage(page, "administration");
    await page.locator(".metrics a").filter({ hasText: "Verified" }).click();
    await visible(page, "tbody .smallbutton");
    assert.equal(
      await page
        .getByLabel("Verification status", { exact: true })
        .inputValue(),
      "Verified",
    );
    await press(page, "Review");
    await visible(page, ".details");
    await checkPage(page, "review");
    await page
      .getByText("Activity and credential history", { exact: true })
      .click();
    await visible(page, ".user-inspection .identity-card");
    await press(page, "Close review");
    await visit(page, "/alerts", ".findings");
    await checkPage(page, "alerts");
    await visit(page, "/blockchain", ".details");
    await press(page, "Blockchain Explorer");
    await visible(page, "tbody tr");
    await checkPage(page, "transactions");
    await visit(page, "/connected-applications", ".application-row");
    await checkPage(page, "applications");
    await visit(page, "/settings", ".setting-link");
    await page.getByText("Identity reviews", { exact: true }).click();
    await visible(page, '[aria-label="Search users"]');
    await page.setViewportSize({ width: 360, height: 800 });
    await visit(page, "/users", "tbody tr");
    await checkPage(page, "phoneUsers");
  } finally {
    await page.close();
  }
}
