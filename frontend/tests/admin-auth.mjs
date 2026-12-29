// Disposable authentication smoke test; no operational account is created.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { isAbsolute, relative, resolve } from 'node:path';
import { chromium } from 'playwright-core';

const backend = resolve('../backend');
const directory = await mkdtemp(resolve(backend, 'data/admin-security-tests-browser-'));
const python = resolve(backend, process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python');
const username = 'review_' + randomBytes(8).toString('hex');
const email = randomUUID() + '@example.org';
const password = 'Aa1!' + randomBytes(24).toString('hex');
const env = {
  ...process.env,
  VERITY_DATABASE_URL: 'sqlite:///' + resolve(directory, 'application.db').replaceAll('\\', '/'),
  JWT_SECRET: randomBytes(32).toString('hex'),
  MATCHING_SECRET: randomBytes(32).toString('hex'),
  IDENTITY_KEY: randomBytes(32).toString('base64'),
  VERITY_BLOCKCHAIN_WORKER: '0', COOKIE_SECURE: 'false',
  VERITY_API_ORIGIN: 'http://127.0.0.1:18082',
  TEST_ADMIN_USERNAME: username, TEST_ADMIN_EMAIL: email, TEST_ADMIN_PASSWORD: password,
};
delete env.SSLKEYLOGFILE;
const children = [];
let browser;
async function ready(url, child) {
  for (let attempt = 0; attempt < 240; attempt++) {
    if (child.exitCode !== null) throw Error('Test server exited before startup');
    try { if ((await fetch(url)).ok) return; } catch {}
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  throw Error('Test server startup timed out');
}
try {
  const created = spawnSync(python, ['-c', `import os
from scripts.create_admin import create_admin
password=os.environ['TEST_ADMIN_PASSWORD']
create_admin(os.environ['TEST_ADMIN_USERNAME'],os.environ['TEST_ADMIN_EMAIL'],password,password)`], {
    cwd: backend, env, encoding: 'utf8', windowsHide: true,
  });
  assert.equal(created.status, 0, 'Disposable administrator creation failed');
  // The server processes do not need test account provisioning secrets.
  delete env.TEST_ADMIN_USERNAME; delete env.TEST_ADMIN_EMAIL; delete env.TEST_ADMIN_PASSWORD;
  const api = spawn(python, ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', '18082'], { cwd: backend, env, stdio: 'ignore', windowsHide: true });
  children.push(api);
  const ui = spawn(process.execPath, ['node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', '15176', '--strictPort'], { cwd: process.cwd(), env, stdio: 'ignore', windowsHide: true });
  children.push(ui);
  await Promise.all([ready('http://127.0.0.1:18082/openapi.json', api), ready('http://127.0.0.1:15176', ui)]);
  browser = await chromium.launch({ channel: 'chrome', headless: true });
  let recovery;
  for (const identifier of [username.toUpperCase(), email]) {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto('http://127.0.0.1:15176/admin-login');
    await page.getByLabel('Username or email', { exact: true }).fill(identifier);
    await page.getByLabel('Password', { exact: true }).fill(password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    if (!recovery) {
      const setup = await page.locator('code').textContent();
      const otp = spawnSync(python, ['-c', 'import sys,pyotp;print(pyotp.TOTP(sys.stdin.read().strip()).now())'], {
        input: setup, encoding: 'utf8', windowsHide: true,
      });
      assert.equal(otp.status,0);
      await page.getByLabel('Six-digit setup code').fill(otp.stdout.trim());
      await page.getByRole('button', { name: 'Verify authentication' }).click();
      recovery = (await page.locator('pre').textContent()).split('\n')[0];
      await page.getByRole('button', { name: 'I saved these privately' }).click();
    } else {
      await page.getByLabel('Authenticator or recovery code').fill(recovery);
      await page.getByRole('button', { name: 'Verify authentication' }).click();
    }
    await page.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor({ timeout: 30000 });
    assert.deepEqual(await page.locator('aside nav a span').allTextContents(),['Dashboard','Users','Suspicious Activities','Credentials','Connected Applications','Settings']);
    await page.getByRole('link',{name:'Settings',exact:true}).click();
    assert.equal(await page.getByText('Developer settings',{exact:true}).count(),0);
    assert.equal(await page.evaluate(async () => (await fetch('/api/admin/stats')).status), 200);
    await context.close();
  }
  console.log('Browser authentication passed: CLI-created administrator, username/email login with MFA enrollment and recovery, protected dashboard and application startup.');
  // No active identity model in this database. A new holder awaits manual review.
  const origin = 'http://127.0.0.1:15176';
  const holderContext = await browser.newContext();
  const holder = await holderContext.newPage();
  const calls = [];
  holder.on('request', req => calls.push(new URL(req.url()).pathname));
  await holder.goto(origin + '/workspace');
  await holder.waitForURL(origin + '/login');
  await holder.getByRole('link', { name: 'Create an account' }).click();
  const registration = {
    full_name: 'New Holder', email: 'new@example.org', phone: '9876500001',
    date_of_birth: '1996-06-01', address: '17 Fictional Street',
    demo_identity_number: 'DEMO-TESTNEW', password, confirm_password: password,
  };
  for (const [name, value] of Object.entries(registration))
    await holder.locator('input[name="' + name + '"]').fill(value);
  await holder.getByRole('button', { name: 'Create account' }).click();
  await holder.waitForURL(origin + '/login?review=1', { timeout: 90000 });
  // Delay the genuine signed-out profile response until after authentication.
  const suspended = Promise.withResolvers();
  const release = Promise.withResolvers();
  await holder.route('**/api/users/me', async route => {
    const response = await route.fetch();
    suspended.resolve(response.status());
    await release.promise;
    await route.fulfill({ response });
  }, { times: 1 });
  await holder.reload();
  assert.equal(await suspended.promise, 401);
  await holder.getByLabel('Email address').fill(registration.email);
  await holder.getByLabel('Password', { exact: true }).fill(password);
  await holder.getByRole('button', { name: 'Sign in' }).click();
  await holder.waitForURL(origin + '/workspace');
  release.resolve();
  await holder.getByText('No credential has been issued.').waitFor();
  await holder.getByRole('link', { name: 'Digital Credential' }).click();
  await holder.getByText('No credential has been issued.').waitFor();
  await holder.reload();
  await holder.getByRole('link', { name: 'View status' }).click();
  await holder.getByRole('heading', { name: 'Waiting for identity approval' }).waitFor();
  await holder.goto(origin + '/workspace/users');
  await holder.waitForURL(origin + '/workspace');
  await holder.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor();
  assert.equal((await holder.request.get(origin + '/api/admin/users')).status(), 403);
  assert.equal((await holder.request.get(origin + '/api/integration/applications')).status(), 403);
  assert(!calls.some(path => path.startsWith('/api/zk/') || path === '/api/identity/status/check'));
  const otherTab = await holderContext.newPage();
  await otherTab.goto(origin + '/workspace');
  await otherTab.getByText('No credential has been issued.').waitFor();
  holder.once('dialog', dialog => dialog.accept());
  await holder.getByRole('button', { name: 'Logout' }).click();
  await holder.waitForURL(origin + '/');
  await otherTab.waitForURL(origin + '/login');
  await holder.goto(origin + '/workspace/credentials');
  await holder.waitForURL(origin + '/login');
  console.log('New pending holder dashboard, role isolation, reload and logout passed.');
  await otherTab.close();
  async function signIn(admin = false) {
    await holder.getByLabel(admin ? 'Username or email' : 'Email address').fill(admin ? username : registration.email);
    await holder.getByLabel('Password', { exact: true }).fill(password);
    await holder.getByRole('button', { name: 'Sign in' }).click();
  }
  await signIn();
  await holder.waitForURL(origin + '/workspace');
  await holder.goto(origin + '/workspace/security-center');
  await holder.getByLabel('Current password', { exact: true }).fill(password);
  await holder.getByRole('button', { name: 'Set up authenticator' }).click();
  const setupKey = await holder.locator('code').textContent();
  const setupCode = spawnSync(python, ['-c', 'import sys,pyotp;print(pyotp.TOTP(sys.stdin.read().strip()).now())'], {
    input: setupKey, encoding: 'utf8', windowsHide: true,
  });
  assert.equal(setupCode.status, 0);
  await holder.getByLabel('Authenticator code', { exact: true }).fill(setupCode.stdout.trim());
  await holder.getByRole('button', { name: 'Enable MFA' }).click();
  const codes = (await holder.locator('pre').textContent()).trim().split('\n');
  assert.equal(new Set(codes).size, 8);
  const input = holder.getByLabel('Authenticator or recovery code');
  const submit = holder.getByRole('button', { name: 'Verify authentication' });
  async function signOut() {
    holder.once('dialog', dialog => dialog.accept());
    const signedOut = holder.waitForResponse(origin + '/api/auth/logout');
    await holder.getByRole('button', { name: 'Logout' }).click();
    assert.equal((await signedOut).status(), 200);
    await holder.waitForURL(origin + '/');
    await holder.goto(origin + '/login');
  }
  const attempts = () => calls.filter(path => path === '/api/auth/challenge/verify').length;
  async function fail(remaining, double = false) {
    const before = attempts();
    await input.fill('X' + randomBytes(10).toString('hex').slice(1));
    if (double) {
      await input.evaluate(el => {
        el.form.requestSubmit();
        el.form.requestSubmit();
      });
    } else await submit.click();
    if (remaining) {
      const noun = remaining === 1 ? 'attempt' : 'attempts';
      await holder.getByText(`Invalid recovery code. ${remaining} ${noun} remaining.`, { exact: true }).waitFor();
    } else await holder.getByRole('timer').waitFor();
    assert.equal(attempts(), before + 1);
  }
  for (let index = 0; index < codes.length; index++) {
    await signOut();
    await signIn();
    if (index === 0) {
      await fail(7, true);
      await holder.reload();
      await signIn();
      await holder.getByText('7 recovery code attempts remaining.', { exact: true }).waitFor();
      for (let remaining = 6; remaining >= 1; remaining--) await fail(remaining);
    }
    await input.fill('  ' + codes[index].toLowerCase() + '  ');
    await submit.click();
    await holder.waitForURL(origin + '/workspace');
    await holder.getByText('No credential has been issued.').waitFor();
    const status = await (await holder.request.get(origin + '/api/auth/security')).json();
    assert.equal(status.authentication_level, 'Recovery');
    assert.equal(status.recovery_codes_remaining, 7 - index);
  }
  await signOut();
  await signIn();
  await holder.getByText('No unused recovery codes remain. Use your authenticator.').waitFor();
  await input.fill(codes[0]);
  assert(await submit.isDisabled());
  // The disposable administrator still has unused recovery codes.
  await holder.goto(origin + '/admin-login');
  await signIn(true);
  for (let remaining = 7; remaining >= 0; remaining--) await fail(remaining);
  const timer = holder.getByRole('timer');
  const started = await timer.innerText();
  assert.match(started, /15:00|14:59/);
  await holder.waitForFunction(value => document.querySelector('[role=timer]')?.innerText !== value, started);
  await holder.clock.install();
  await holder.reload();
  await timer.waitFor();
  await signIn(true);
  await input.fill(recovery);
  assert(await submit.isDisabled());
  await input.fill(setupCode.stdout.trim());
  assert(await submit.isEnabled());
  // The password challenge expires first. Changing the browser clock alone
  // must not reset the account's server-side recovery deadline.
  await holder.clock.fastForward(301000);
  await holder.getByText('Your sign-in challenge expired. Sign in again to continue.').waitFor();
  assert(await timer.isVisible());
  await holder.clock.fastForward(600000);
  await timer.waitFor({ state: 'detached' });
  await signIn(true);
  await timer.waitFor();
  await input.fill(recovery);
  assert(await submit.isDisabled());
  console.log('All eight single-use recovery codes, duplicate submission, refresh and countdown passed.');
} finally {
  if (browser) await browser.close();
  for (const child of children.reverse()) {
    if (child.exitCode === null) {
      if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { windowsHide: true, stdio: 'ignore' });
      else child.kill('SIGTERM');
      await new Promise(resolve => { if (child.exitCode !== null) resolve(); else child.once('exit', resolve); });
    }
  }
  const withinData = relative(resolve(backend, 'data'), resolve(directory));
  assert(withinData && !withinData.startsWith('..') && !isAbsolute(withinData));
  await rm(directory, { recursive: true, force: true });
}
