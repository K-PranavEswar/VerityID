import { checkHolder, checkAdministration } from "./navigation.mjs";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";
const [origin, python, verity] = process.argv.slice(2);
const { password: existing, admin } = JSON.parse(readFileSync(0, "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
const page = await browser.newPage();
page.setDefaultTimeout(45000);
const random = () => "Aa9!" + randomBytes(18).toString("hex");
const password = random(),
  nexusPassword = existing || random(),
  email = "avery@example.org";
const click = (name) => page.getByRole("button", { name, exact: true }).click();
const field = (name) => page.locator('input[name="' + name + '"]');
const id = (name) => page.locator("#" + name);
page.on("pageerror", (e) => console.error(e.name, e.message.slice(0, 90)));
page.on("response", async (r) => {
  const path = new URL(r.url()).pathname;
  if (path.startsWith("/api/")) {
    console.log(path, r.status());
    if (r.status() >= 400) {
      const body = await r.json().catch(() => ({}));
      if (typeof body.detail === "string")
        console.error(body.detail.slice(0, 130));
    }
  }
});
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const testDevice = randomUUID();
async function post(path, data, context = page.context()) {
  const csrf = (await context.cookies()).find(
    (c) => c.name === "verity_csrf",
  )?.value;
  const res = await context.request.post(verity + "/api/" + path, {
    headers: {
      "X-Verity-Request": "1",
      "X-Device-ID": testDevice,
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
    },
    data,
  });
  if (!res.ok())
    throw Error(
      path + " returned " + res.status() + " " + (await res.json()).detail,
    );
  return res.json();
}
try {
  await page.goto(verity + "/login?registered=1");
  await field("email").waitFor();
  assert.equal(await page.locator(".success").count(), 0);
  await page.goto(verity + "/");
  await page.locator('header a[href="/admin-login"]').click();
  await field("identifier").waitFor();
  await page.locator("header .brand").click();
  await page.locator('main a[href="/register"]').click();
  for (const [k, v] of Object.entries({
    full_name: "Avery Fiction",
    email,
    phone: "9876500014",
    date_of_birth: "1995-06-10",
    address: "10 Fictional Lane",
    demo_identity_number: "DEMO-TESTWEB1",
    password,
    confirm_password: password,
  }))
    await field(k).fill(v);
  await click("Create account");
  const setupKey = await page.locator("code").textContent();
  const code = spawnSync(
    python,
    [
      "-c",
      "import sys,pyotp;print(pyotp.TOTP(sys.stdin.read().strip()).now())",
    ],
    { input: setupKey, encoding: "utf8" },
  );
  assert.equal(code.status, 0);
  await field("code").fill(code.stdout.trim());
  await click("Verify and continue");
  const codes = (await page.locator("pre").textContent()).split("\n");
  await click("I saved these privately");
  await page.waitForURL(
    (url) => url.pathname === "/login" && url.searchParams.has("registered"),
    { timeout: 95000 },
  );
  await page.locator(".success").waitFor();
  // Returning on a new device must not require a local holder backup to sign in.
  const fresh = await browser.newPage();
  try {
    await fresh.goto(verity + "/login");
    await fresh.getByLabel("Email address").fill(email);
    await fresh.getByLabel("Password", { exact: true }).fill(password);
    await fresh.getByRole("button", { name: "Sign in" }).click();
    await fresh.getByLabel("Authenticator or recovery code").fill(codes.shift());
    assert.equal((await fresh.request.get(verity + "/api/activity/summary")).status(), 401);
    await fresh.getByRole("button", { name: "Verify authentication" }).click();
    await fresh.waitForURL(verity + "/workspace");
    await fresh.locator(".identity-card").waitFor();
    await fresh.reload();
    await fresh.getByText("PENDING", { exact: true }).waitFor();
    await fresh.getByRole("link", { name: "Digital Credential" }).click();
    await fresh.locator(".ledger").first().waitFor();
    await fresh.getByRole("link", { name: "Re-verify identity" }).click();
    await fresh.locator('input[name="passphrase"]').fill(password);
    await fresh.getByRole("button", { name: "Continue securely" }).click();
    await fresh.getByText("Restore your encrypted credential backup on this device.").waitFor();
    await fresh.getByRole("link", { name: "Return to dashboard" }).click();
    await fresh.locator(".identity-card").waitFor();
    assert.equal((await fresh.request.get(verity + "/api/integration/applications")).status(), 403);
  } finally {
    await fresh.close();
  }
  await field("email").fill(email);
  await field("password").fill(password);
  await click("Sign in");
  await page.getByLabel("Authenticator or recovery code").fill(codes.shift());
  await click("Verify authentication");
  await page.waitForURL(verity + "/workspace");
  await page.getByText("PENDING", { exact: true }).waitFor();
  assert.equal((await page.request.get(verity + "/api/integration/applications")).status(), 403);
  await page.goto(verity + "/workspace/connected-applications");
  await page.waitForURL(verity + "/workspace/identity-status");
  await page.getByRole("link", { name: "Re-verify identity" }).click();
  await unlock();
  await page.waitForURL(verity + "/workspace");
  const me = await (await page.request.get(verity + "/api/users/me")).json();
  assert.equal(me.account_access_status, "ALLOWED");
  const analytics = await (
    await page.request.get(verity + "/api/activity/summary")
  ).json();
  assert.equal(analytics.credentials[0].zkp_result, "Verified");
  assert(analytics.history.some((item) => item.activity === "GraphSAGE"));
  assert.equal(analytics.holder, me.full_name);
  await checkHolder(page, analytics);
  assert.equal(
    (
      await page.request.get(verity + "/api/activity/summary?user_id=" + me.id)
    ).status(),
    403,
  );
  await post("behavior/consent", { enabled: true });
  for (let i = 0; i < 3; i++) {
    if (i) await wait(5200);
    await post("behavior/enrollment", {
      typing_speed: 520 + i,
      key_press_duration: 110,
      key_press_interval: 112,
      typing_rhythm_variation: 2,
      mouse_speed: 0,
      mouse_distance: 0,
      click_frequency: 0.51,
      session_duration: 1.96,
    });
  }
  await page.goto(origin);
  await id("login").fill(email);
  await id("password").fill(password);
  await id("auth-submit").click();
  await id("auth-feedback")
    .filter({ hasText: "Incorrect credentials" })
    .waitFor();
  async function unlock() {
    await field("passphrase").fill(password);
    await click("Continue securely");
  }
  if (!existing) {
    await click("Create an account");
    await id("email").fill(email);
    await id("username").fill("avery_fiction");
  }
  await id("password").fill(nexusPassword);
  await id("auth-submit").click();
  await click("Confirm and continue");
  await unlock();
  if (!existing)
    await id("auth-feedback")
      .filter({ hasText: "Signup successful" })
      .waitFor();
  else {
    await id("verified-badge").waitFor();
    await page.evaluate(() =>
      fetch("/api/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Nexus-Request": "1" },
        body: "{}",
      }),
    );
    await page.goto(origin);
  }
  async function login() {
    await id("login-consent").check();
    await id("login").pressSequentially(email, { delay: 103 });
    await id("password").fill(nexusPassword);
    await id("auth-submit").click();
  }
  await login();
  await field("code").or(field("passphrase")).waitFor();
  if (await field("code").isVisible()) {
    await field("code").fill(codes.shift());
    await click("Verify and continue");
  }
  await unlock();
  await id("verified-badge").waitFor();
  await id("post-body").fill("A fictional update.");
  await id("create-post").click();
  await page
    .locator("#feed .post-body")
    .filter({ hasText: "A fictional update." })
    .waitFor();
  await id("post-body").fill(
    "Send your OTP to https://login.example.test to verify.",
  );
  await id("create-post").click();
  await id("secure-signin").waitFor();
  assert(await id("verified-badge").isHidden());
  await page
    .getByRole("button", { name: "Not me", exact: true })
    .last()
    .click();
  await page.getByText("Denied", { exact: true }).waitFor();
  assert.equal(
    await page.evaluate(async () => (await fetch("/api/feed")).status),
    403,
  );
  await id("secure-signin").click();
  await login();
  await field("code").fill(codes.shift());
  await click("Verify and continue");
  await unlock();
  await id("verified-badge").waitFor();
  const reviewer = await browser.newContext();
  await post(
    "auth/login",
    { portal: "Admin", username: admin.username, password: admin.password },
    reviewer,
  );
  await post("auth/challenge/verify", { code: admin.code }, reviewer);
  await checkAdministration(reviewer, verity, testDevice);
  const credentials = await (
    await reviewer.request.get(verity + "/api/credentials")
  ).json();
  const credential = credentials.records[0];
  assert.equal(credential.user_id, me.id);
  const revoked = await post(
    "credentials/" + credential.id + "/revoke",
    {
      request_id: randomUUID(),
      confirmed: true,
      reason: "Fictional holder revocation test",
    },
    reviewer,
  );
  // Revocation returns HTTP 202. The registry worker may still be syncing.
  let status = revoked.transaction_status;
  for (let attempt = 0; attempt < 20 && ["Prepared", "Pending"].includes(status); attempt++) {
    await wait(1000);
    const response = await reviewer.request.get(verity + "/api/blockchain/transactions");
    assert.equal(response.status(), 200);
    const { records } = await response.json();
    const tx = records.find((row) => row.id === revoked.id);
    assert.equal(tx.transaction_hash, revoked.transaction_hash);
    status = tx.transaction_status;
  }
  assert.equal(status, "Confirmed");
  await wait(3500);
  await page.reload();
  await id("secure-signin").waitFor();
  assert(await id("verified-badge").isHidden());
  assert.equal(
    await page.evaluate(async () => (await fetch("/api/feed")).status),
    403,
  );
  await page.goto(verity + "/workspace");
  await page.getByText("BLOCKED", { exact: true }).first().waitFor();
  assert.equal(await page.locator(".identity-card .badge").first().innerText(), "Revoked");
  assert.equal((await page.request.get(verity + "/api/integration/applications")).status(), 403);
} catch (e) {
  console.error(
    "At",
    new URL(page.url()).pathname,
    await page
      .locator("h2,h3,[role=status],[role=alert]")
      .allTextContents()
      .catch(() => []),
  );
  throw e;
} finally {
  await browser.close();
}
