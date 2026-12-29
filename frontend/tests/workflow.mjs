// Run from frontend with the backend virtual environment and Chrome installed.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, rm, unlink, writeFile, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "playwright-core";
const backend = resolve("../backend"),
  python = resolve(
    backend,
    process.platform === "win32"
      ? ".venv/Scripts/python.exe"
      : ".venv/bin/python",
  );
const db = resolve(backend, "data", "browser-" + randomUUID() + ".db");
const labDirectory = await mkdtemp(resolve(backend, "data", "browser-lab-"));
const password = "Local1" + randomBytes(16).toString("hex");
const adminEmail = randomUUID() + "@example.org";
const adminUsername = "review_" + randomBytes(8).toString("hex");
const env = {
  ...process.env,
  VERITY_DATASET_DIR: labDirectory,
  VERITY_DEVELOPER_TOOLS: "1",
  VERITY_DATABASE_URL: "sqlite:///" + db.replaceAll("\\", "/"),
  IDENTITY_KEY: randomBytes(32).toString("base64"),
  MATCHING_SECRET: randomBytes(32).toString("hex"),
  JWT_SECRET: randomBytes(32).toString("hex"),
  COOKIE_SECURE: "false",
  TEST_PASSWORD: password,
  TEST_ADMIN_EMAIL: adminEmail,
  TEST_ADMIN_USERNAME: adminUsername,
  VERITY_API_ORIGIN: "http://127.0.0.1:18081",
  BLOCKCHAIN_RPC_URL: "http://127.0.0.1:18546",
};
const base = "http://127.0.0.1:15174";
const children = [];
let browser;
async function ready(url, child) {
  for (let n = 0; n < 480; n++) {
    if (child.exitCode !== null) throw Error("Test server exited");
    try {
      if ((await fetch(url)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw Error("Test server timed out");
}
async function login(page, admin) {
  await page.goto(base + (admin ? "/admin-login" : "/login"));
  await page
    .getByLabel(admin ? "Username or email" : "Email address")
    .fill(admin ? adminUsername : "avery@example.org");
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  if (admin) {
    const totp = spawnSync(
      python,
      ["-c", "import sys,pyotp;print(pyotp.TOTP(sys.stdin.read()).now())"],
      { input: await page.locator("code").textContent(), encoding: "utf8", windowsHide: true },
    );
    assert.equal(totp.status, 0);
    await page.getByLabel("Six-digit setup code").fill(totp.stdout.trim());
    await page.getByRole("button", { name: "Verify authentication" }).click();
    await page.getByRole("button", { name: "I saved these privately" }).click();
  }
  await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor({timeout:120000});
}
async function identityAccess(page,backup,passphrase,expected='ALLOWED') {
  await page.goto(base+'/workspace/identity-status');
  await page.getByRole('link',{name:'Re-verify identity',exact:true}).click();
  await page.getByText('Restore a credential from another device').click();
  await page.locator('input[name="backup"]').setInputFiles(backup);
  await page.getByLabel('Unlock credential',{exact:true}).fill(passphrase);
  const checked=page.waitForResponse(r=>r.url().endsWith('/identity/status/check')&&r.request().postDataJSON()?.proof,{timeout:120000});
  await page.getByRole('button',{name:'Continue securely',exact:true}).click();
  const response=await checked;
  assert.equal(response.status(),200);
  assert.equal((await response.json()).status.account_access_status,expected);
  const payload=response.request().postDataJSON();
  assert(!('dob' in payload)&&!('holderSecret' in payload));
  if (expected === 'ALLOWED') await page.waitForURL(base+'/workspace');
  else await page.getByRole('link',{name:'Account status and recovery'}).click();
}
try {
  for (const url of [base, env.VERITY_API_ORIGIN, env.BLOCKCHAIN_RPC_URL]) {
    let occupied = false;
    try {
      await fetch(url);
      occupied = true;
    } catch {}
    assert.equal(occupied, false, "Browser test port already in use");
  }
  const chain = spawn(process.execPath, ['node_modules/hardhat/dist/src/cli.js','node','--network','local','--hostname','127.0.0.1','--port','18546'], {cwd:resolve('../blockchain'),env,windowsHide:true,stdio:'ignore'});
  children.push(chain);
  let chainReady=false;
  for(let n=0;n<100;n++){
    if(chain.exitCode!==null)throw Error('Isolated Ethereum node exited');
    try{const r=await fetch(env.BLOCKCHAIN_RPC_URL,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'eth_chainId',params:[]})});if((await r.json()).result==='0x7a69'){chainReady=true;break}}catch{}
    await new Promise(r=>setTimeout(r,100));
  }
  assert(chainReady,'Isolated Ethereum node did not start');
  const deployment = resolve(labDirectory, "blockchain-deployment.json");
  const signingFile = resolve(labDirectory, "test-signing-key");
  const deployed = spawnSync(
    process.execPath,
    ["scripts/deploy-test.mjs", deployment, signingFile],
    { cwd: resolve("../blockchain"), env, encoding: "utf8", windowsHide: true },
  );
  assert.equal(deployed.status, 0, deployed.stderr);
  env.BLOCKCHAIN_DEPLOYMENT = deployment;
  env.BLOCKCHAIN_PRIVATE_KEY = (await readFile(signingFile, "utf8")).trim();
  await unlink(signingFile);
  const seed = spawnSync(
    python,
    [
      "-c",
      `import os
from app.database import Base,Session,engine
from app.models import User
from app.security import hasher
Base.metadata.create_all(engine)
with Session() as db:
    db.add(User(full_name=os.environ["TEST_ADMIN_USERNAME"],username=os.environ["TEST_ADMIN_USERNAME"],email=os.environ["TEST_ADMIN_EMAIL"],role="Admin",verification_status="Verified",password_hash=hasher.hash(os.environ["TEST_PASSWORD"])))
    db.commit()
from ml.config import artifacts
from app.services.fraud_detection import register_model
completed=sorted(p for p in artifacts().glob("*") if p.is_dir() and (p/"model_metadata.json").exists())
if completed:
    register_model(completed[-1].name)`,
    ],
    { cwd: backend, env, encoding: "utf8" },
  );
  assert.equal(seed.status, 0, seed.stderr);
  const serve = `import os, time, threading, uvicorn
from pathlib import Path
server=uvicorn.Server(uvicorn.Config("app.main:app",host="127.0.0.1",port=18081))
def shutdown():
    marker=Path(os.environ["VERITY_DATASET_DIR"])/"stop-test-server"
    while not marker.exists():
        time.sleep(.15)
    server.should_exit=True
threading.Thread(target=shutdown,daemon=True).start()
server.run()`;
  const api = spawn(python, ["-c", serve], {
    cwd: backend,
    env,
    windowsHide: true,
    stdio: ["pipe", "ignore", "inherit"],
  });
  children.push(api);
  await ready(env.VERITY_API_ORIGIN + "/openapi.json", api);
  const vite = spawn(
    process.execPath,
    ["node_modules/vite/bin/vite.js", "--port", "15174", "--strictPort"],
    { env, windowsHide: true, stdio: "ignore" },
  );
  children.push(vite);
  await ready(base, vite);
  browser = await chromium.launch({ channel: "chrome", headless: true });
  const user = await browser.newPage({
    viewport: { width: 1280, height: 850 },
  });
  const admin = await browser.newPage();
  const errors = [];
  for (const p of [user, admin]) {
    p.setDefaultTimeout(12000);
    p.setDefaultNavigationTimeout(60000);
    p.on("pageerror", (e) => errors.push(e.message));
    p.on("dialog", (d) => d.accept());
  }
  await user.goto(base);
  await user.getByRole("heading", { level: 1 }).waitFor();
  await user.getByRole("link", { name: "Create account" }).click();
  for (const [k, v] of Object.entries({
    full_name: "Avery Example",
    email: "avery@example.org",
    phone: "9876500001",
    date_of_birth: "1995-06-10",
    address: "10 Fictional Lane",
    demo_identity_number: "DEMO-BROWSER1",
    password,
    confirm_password: password,
  })) {
    await user.locator('input[name="' + k + '"]').fill(v);
  }
  await user.getByRole("button", { name: "Create account" }).click();
  await user.waitForURL(url => url.pathname === "/login" && url.searchParams.get("review") === "1", {timeout:90000});
  await login(user, false);
  await user.goto(base+'/workspace/devices');
  await user.waitForURL('**/workspace/identity-status');
  assert.equal(await user.evaluate(async()=> (await fetch('/api/devices')).status),403);
  await user.getByText("Waiting for identity approval", { exact: true }).waitFor();
  await login(admin, true);
  await admin.getByRole("link", { name: "Settings" }).click();
  await admin.getByText("Developer settings", { exact: true }).click();
  await admin.getByRole("link", { name: "Identity models" }).click();
  await admin
    .getByRole("button", { name: "View results", exact: true })
    .first()
    .click();
  await admin
    .getByRole("heading", { name: "Measured held-out evaluation" })
    .waitFor();
  await admin
    .getByRole("button", { name: "Activate", exact: true })
    .first()
    .click();
  await admin.getByRole("button", { name: "Predictions", exact: true }).click();
  await admin
    .getByLabel("Select an account for analysis")
    .selectOption({ index: 1 });
  await admin
    .getByRole("button", { name: "Analyze account", exact: true })
    .click();
  await admin
    .getByRole("heading", { name: /Scored/ })
    .waitFor({ timeout: 60000 });
  await admin.getByLabel("Review outcome").selectOption("False positive");
  await admin
    .getByLabel("Investigation notes")
    .fill("Browser test manual identity review completed");
  await admin.getByRole("button", { name: "Save investigation" }).click();
  await admin
    .getByText("Browser test manual identity review completed", { exact: true })
    .waitFor();
  await admin.goto(base + "/workspace/data-lab");
  await admin
    .getByRole("button", { name: "Dataset Generator", exact: true })
    .click();
  await admin.getByLabel("Synthetic accounts", { exact: true }).fill("180");
  await admin.getByLabel("Behavioral sessions", { exact: true }).fill("360");
  await admin
    .getByRole("button", { name: "Generate Dataset", exact: true })
    .click();
  await admin
    .getByText("Generate completed", { exact: true })
    .waitFor({ timeout: 60000 });
  const download = admin.waitForEvent("download");
  await admin.getByRole("link", { name: "Export CSV", exact: true }).click();
  assert.equal(
    (await download).suggestedFilename(),
    "synthetic_identity_dataset.csv",
  );
  await admin
    .getByRole("button", { name: "Dataset Explorer", exact: true })
    .click();
  await admin.getByLabel("Simulated class").selectOption("1");
  await admin.locator("tbody tr").first().waitFor();
  const account = await admin.locator("tbody tr td").first().textContent();
  await admin
    .getByRole("button", { name: "Identity Graph Explorer", exact: true })
    .click();
  await admin.getByLabel("Graph account ID").fill(account);
  await admin.getByRole("button", { name: "Find account" }).click();
  await admin.getByText("Simulation label · Fraudulent").waitFor();
  await admin.locator(".graphcanvas canvas").first().waitFor();
  await admin
    .getByRole("button", { name: "Behavioral Data Explorer", exact: true })
    .click();
  await admin.getByRole("heading", { name: "Mouse speed (px/s)" }).waitFor();
  await admin
    .getByRole("button", { name: "Dataset Quality Report", exact: true })
    .click();
  await admin.getByRole("heading", { name: "Dataset checks passed" }).waitFor();
  await admin.goto(base + "/workspace/verification");
  await admin.getByRole("button", { name: "Review", exact: true }).click();
  await admin.getByText("DEMO-BROWSER1", { exact: true }).waitFor();
  await admin.getByRole("button", { name: "Approve identity" }).click();
  await admin.getByText("Record updated.").waitFor();
  await user.getByRole("button", { name: "Refresh status" }).click();
  await user.getByText("Verified", { exact: true }).waitFor();
  await user.goto(base + "/workspace/security-center");
  await user.getByLabel("Current password", { exact: true }).fill(password);
  await user
    .getByRole("button", { name: "Set up authenticator", exact: true })
    .click();
  await user.locator("code").waitFor();
  const secret = await user.locator("code").textContent();
  const totp = spawnSync(
    python,
    ["-c", "import sys,pyotp;print(pyotp.TOTP(sys.stdin.read()).now())"],
    { input: secret, encoding: "utf8", windowsHide: true },
  );
  assert.equal(totp.status, 0);
  await user
    .getByLabel("Authenticator code", { exact: true })
    .fill(totp.stdout.trim());
  await user.getByRole("button", { name: "Enable MFA", exact: true }).click();
  await user
    .getByRole("heading", { name: "Save your recovery codes" })
    .waitFor();
  const recovery = (await user.locator("pre").textContent()).trim().split("\n");
  assert.equal(recovery.length, 8);
  await user.getByRole("button", { name: "I saved the codes" }).click();
  await user.goto(base + "/workspace/privacy-center");
  const zkResponses=[];
  user.on('response',r=>{if(r.url().includes('/api/zk/'))zkResponses.push([new URL(r.url()).pathname,r.status()])});
  await user.getByText("Create or reissue a version 2 holder credential",{exact:true}).click();
  const vaultPassword="Local vault "+randomBytes(16).toString("hex");
  await user.getByLabel("New backup passphrase",{exact:true}).fill(vaultPassword);
  const downloaded=user.waitForEvent("download",{timeout:120000});
  downloaded.catch(()=>{});
  const bound=user.waitForResponse(r=>r.url().includes('/zk/issuance/')&&r.url().endsWith('/proof'),{timeout:120000});
  bound.catch(()=>{});
  await user.getByRole("button",{name:"Create encrypted backup and binding proof",exact:true}).click();
  const backup=resolve(labDirectory,'encrypted-holder.json');
  try { await (await downloaded).saveAs(backup); }
  catch(e) { console.error('Enrollment URL:',user.url());console.error('Enrollment status:',await user.locator('[role="status"]').allTextContents());console.error('ZK responses:',zkResponses);console.error('Invalid form fields:',await user.locator('input:invalid').evaluateAll(nodes=>nodes.map(n=>({name:n.name,message:n.validationMessage}))));console.error('Browser errors:',errors);throw e; }
  const saved=await readFile(backup,'utf8');
  assert(!saved.includes('holderSecret')&&!saved.includes('credentialContext'));
  assert.equal((await bound).status(),200);
  await admin.goto(base + "/workspace/zk-management");
  await admin.getByRole("button",{name:"Holder issuance",exact:true}).click();
  await admin.getByRole("button",{name:"Review binding request",exact:true}).first().click();
  await admin.getByLabel("Holder issuance review reason",{exact:true}).fill("Fictional holder binding verified in browser test");
  const issued=admin.waitForResponse(r=>r.url().includes('/zk/issuance/')&&r.url().endsWith('/approve'));
  await admin.getByRole("button",{name:"Approve holder credential",exact:true}).click();
  assert.equal((await issued).status(),202);
  await identityAccess(user,backup,vaultPassword);
  await user.goto(base + "/workspace/privacy-center");
  await user.reload();
  await user.getByLabel("Encrypted holder backup",{exact:true}).setInputFiles(backup);
  await user.getByLabel("Backup passphrase",{exact:true}).fill(vaultPassword);
  await user.getByRole("button",{name:"Unlock backup locally",exact:true}).click();
  await user.getByText("Holder backup unlocked locally.",{exact:true}).waitFor();
  for(const claim of ['verified_identity','age_over_18','credential_validity']){
    await user.getByLabel("Verification claim",{exact:true}).selectOption(claim);
    await user.getByRole("button",{name:"Review verification request",exact:true}).click();
    await user.getByRole("heading",{name:"Confirm the verification purpose",exact:true}).waitFor();
    const checked=user.waitForResponse(r=>r.url().endsWith('/zk/verify'),{timeout:120000});
    await user.getByRole("button",{name:"Generate Proof",exact:true}).click();
    const response=await checked;
    assert.equal(response.status(),200);
    assert.equal((await response.json()).verification_status,'Verified');
    const submitted=response.request().postDataJSON();
    assert(!('dob' in submitted)&&!('holderSecret' in submitted)&&!('credentialContext' in submitted));
  }
  await user.getByRole('button',{name:'Lock local credential',exact:true}).click();
  await user.setViewportSize({width:375,height:812});
  assert(await user.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Privacy Center mobile overflow');
  await user.setViewportSize({width:1280,height:850});
  await user.getByRole("link", { name: "Settings" }).click();
  await user.getByRole("button", { name: "I consent to collection" }).click();
  await user.getByRole("link", { name: "Open interaction test" }).click();
  await user.getByRole("button", { name: "Start sample" }).click();
  await user
    .getByLabel("Practice phrase")
    .pressSequentially("The quiet river", { delay: 25 });
  const pad = user.getByText("Move and click here");
  const box = await pad.boundingBox();
  await user.mouse.move(box.x + 20, box.y + 15);
  await user.mouse.move(box.x + 100, box.y + 45, { steps: 7 });
  await pad.click();
  await user.getByRole("button", { name: "Finish and save" }).click();
  await user.getByText("Sample saved. Recording has stopped.").waitFor();
  await admin.goto(base + "/workspace/behavior");
  await admin.locator("tbody tr").first().waitFor();
  await user.goto(base + "/workspace/security-center");
  await user
    .getByText("Behavioral Profile Not Ready", { exact: true })
    .waitFor();
  for (let exercise = 0; exercise < 3; exercise++) {
    await user
      .getByRole("button", { name: "Start exercise", exact: true })
      .click();
    await user
      .getByLabel("Practice sentence", { exact: true })
      .pressSequentially("The quiet river flows through the valley.", {
        delay: 120,
      });
    const pad = user.locator("[data-behavior-pointer]");
    const box = await pad.boundingBox();
    await user.mouse.move(box.x + 15, box.y + 70);
    await user.mouse.move(box.x + 200, box.y + 80, { steps: 15 });
    for (let target = 1; target <= 3; target++)
      await user
        .getByRole("button", { name: "Target " + target, exact: true })
        .click();
    const saved = user.waitForResponse(
      (r) =>
        r.url().endsWith("/api/behavior/enrollment") &&
        r.request().method() === "POST",
    );
    await user
      .getByRole("button", { name: "Finish exercise", exact: true })
      .click();
    assert.equal((await saved).status(), 200);
    await user
      .getByRole("button", { name: "Start exercise", exact: true })
      .waitFor();
  }
  await user.getByText("Ready", { exact: true }).waitFor();
  await user.getByRole("button", { name: "Logout", exact: true }).click();
  await user.goto(base + "/login");
  await user.getByLabel("Email address").fill("avery@example.org");
  await user.getByLabel("Password", { exact: true }).fill(password);
  await user.getByRole("button", { name: "Sign in", exact: true }).click();
  await user.getByLabel("Authenticator or recovery code").fill(recovery[0]);
  await user
    .getByRole("button", { name: "Verify authentication", exact: true })
    .click();
  await user.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
  await user.getByText("PENDING", {exact:true}).waitFor();
  await identityAccess(user,backup,vaultPassword);
  await user.goto(base+"/workspace");
  await admin.goto(base + "/workspace/takeover-detection");
  await admin
    .getByRole("button", { name: "Model Management", exact: true })
    .click();
  await admin
    .getByRole("button", { name: "Evaluation", exact: true })
    .first()
    .click();
  await admin
    .getByRole("heading", { name: "Held-out synthetic evaluation" })
    .waitFor();
  await admin
    .getByRole("button", { name: "Activate", exact: true })
    .first()
    .click();
  await admin.getByRole("button", { name: "Simulation", exact: true }).click();
  await admin.getByLabel("Scenario").selectOption("Combined changes");
  await admin
    .getByRole("button", { name: "Run simulation", exact: true })
    .click();
  await admin.getByText("Combined changes", { exact: true }).last().waitFor();
  await admin
    .getByRole("link", { name: "Credentials", exact: true })
    .click();
  await admin.getByText("Connected", { exact: true }).waitFor();
  await admin
    .getByRole("button", { name: "Credential Management", exact: true })
    .click();
  const approved = admin.getByLabel("Approved identity", { exact: true });
  await approved
    .locator("option")
    .filter({ hasText: "Avery Example" })
    .waitFor({ state: "attached" });
  await approved.selectOption(
    await approved
      .locator("option")
      .filter({ hasText: "Avery Example" })
      .getAttribute("value"),
  );
  await admin
    .getByLabel("Issuance review reason")
    .fill("Fictional identity reviewed and approved in browser test");
  await admin
    .getByRole("button", { name: "Issue credential", exact: true })
    .click();
  await admin
    .getByText(
      "Transaction confirmed. Only confirmed on-chain changes take effect.",
      { exact: true },
    )
    .waitFor();
  await user
    .getByRole("link", { name: "Digital Credential", exact: true })
    .click();
  await user.getByText("Valid", { exact: true }).first().waitFor();
  for (const [action, result] of [
    ["suspend", "Suspended"],
    ["reactivate", "Valid"],
    ["revoke", "Revoked"],
  ]) {
    await admin
      .getByRole("button", { name: "Manage credential", exact: true })
      .first()
      .click();
    await admin
      .getByLabel("Reviewed action", { exact: true })
      .selectOption(action);
    await admin
      .getByLabel("Investigation reason")
      .fill("Reviewed fictional credential investigation " + action);
    const confirmed = admin.waitForResponse(
      (r) => r.url().endsWith("/" + action) && r.request().method() === "POST",
    );
    await admin
      .getByRole("button", { name: "Submit reviewed change", exact: true })
      .click();
    assert.equal((await confirmed).status(), 202);
    await user.getByRole("button", { name: "Refresh", exact: true }).click();
    await user.locator(".identity-card .badge").first().getByText(result, { exact: true }).waitFor();
  }
  await user.getByText("View credential transactions").first().click();
  await user.locator(".ledger").first().locator("[data-field=transaction_hash]").nth(3).waitFor();
  await admin
    .getByRole("button", { name: "Blockchain Explorer", exact: true })
    .click();
  await admin.getByText("CredentialRevoked", { exact: true }).waitFor();
  for (const [p, route] of [
    [user, "devices"],
    [user, "activity"],
    [admin, "devices"],
    [admin, "activity"],
  ]) {
    await p.goto(base + "/workspace/" + route);
    await p.locator("tbody tr").first().waitFor();
  }
  await admin.goto(base + "/workspace/identity-status-management");
  await admin.getByRole('button',{name:'Review identity access',exact:true}).first().click();
  await admin.getByLabel('Identity review action',{exact:true}).selectOption('request_verification');
  await admin.getByLabel('Identity investigation reason',{exact:true}).fill('Request a fresh proof for the fictional identity investigation');
  let reviewed=admin.waitForResponse(r=>r.url().endsWith('/admin/identity/review'));
  await admin.getByRole('button',{name:'Submit identity review',exact:true}).click();
  assert.equal((await reviewed).status(),200);
  await user.goto(base+'/workspace/identity');
  await user.waitForURL('**/workspace/identity-status');
  assert.equal(await user.evaluate(async()=> (await fetch('/api/identity')).status),403);
  await identityAccess(user,backup,vaultPassword,'PENDING');
  await admin.getByLabel('Identity review action',{exact:true}).selectOption('restore');
  await admin.getByLabel('Identity investigation reason',{exact:true}).fill('Fresh ownership proof and live credential reviewed');
  reviewed=admin.waitForResponse(r=>r.url().endsWith('/admin/identity/review'));
  await admin.getByRole('button',{name:'Submit identity review',exact:true}).click();
  assert.equal((await reviewed).status(),200);
  await user.getByRole('button',{name:'Refresh status',exact:true}).click();
  await user.getByRole('heading',{name:'Identity verified for this session',exact:true}).waitFor();
  await admin.getByRole("link", { name: "Credentials", exact: true }).click();
  await admin.getByRole('button',{name:'Credential Management',exact:true}).click();
  for(const action of ['suspend','reactivate']){
    await admin.getByRole('button',{name:'Manage credential',exact:true}).nth(1).click();
    await admin.getByLabel('Reviewed action',{exact:true}).selectOption(action);
    await admin.getByLabel('Investigation reason',{exact:true}).fill('Reviewed holder credential status for account access '+action);
    const changed=admin.waitForResponse(r=>r.url().endsWith('/'+action)&&r.request().method()==='POST');
    await admin.getByRole('button',{name:'Submit reviewed change',exact:true}).click();
    assert.equal((await changed).status(),202);
    if(action==='suspend'){
      await user.goto(base+'/workspace/identity');
      await user.waitForURL('**/workspace/identity-status');
      await user.getByText('BLOCKED',{exact:true}).waitFor();
      assert.equal(await user.evaluate(async()=> (await fetch('/api/devices')).status),403);
    }else await identityAccess(user,backup,vaultPassword);
  }
  await user.setViewportSize({width:375,height:812});
  assert(await user.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Identity Status mobile overflow');
  await user.setViewportSize({width:1280,height:850});
  await admin.getByRole("link", { name: "Users", exact: true }).click();
  await admin.getByRole("button", { name: "Review", exact: true }).click();
  await admin.getByRole("button", { name: "Suspend account" }).click();
  await admin.getByText("Record updated.").waitFor();
  await user.reload();
  await user.waitForURL("**/login");
  await user.setViewportSize({ width: 375, height: 812 });
  await user.goto(base);
  assert(
    await user.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
    "Mobile layout overflow",
  );
  await user.getByRole("button", { name: "Use dark theme" }).click();
  assert.equal(await user.locator("html").getAttribute("data-theme"), "dark");
  assert.deepEqual(errors, []);
  console.log(
    "Browser workflow passed: prior identity/AI/MFA/credential features, real browser proofs, session-bound identity access, protected URL/API denial, administrator hold and restoration, live credential blocking and re-verification, mobile layout and theme.",
  );
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const child of children.reverse())
    if (child.exitCode === null) {
      const done = new Promise((r) => child.once("exit", r));
      if (child.stdin)
        await writeFile(resolve(labDirectory, "stop-test-server"), "stop");
      else child.kill();
      await done;
    }
  await unlink(db).catch((e) => {
    if (e.code !== "ENOENT") throw e;
  });
  await rm(labDirectory, { recursive: true, force: true });
}
