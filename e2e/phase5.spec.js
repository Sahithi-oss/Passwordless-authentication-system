/**
 * AegisKey Phase 5 — End-to-End Verification Suite (Playwright + Real Chrome Extension MV3)
 *
 * Tests all 9 scenarios against live PostgreSQL (5432), AegisKey Backend (8080),
 * and Demo Relying Party (8081), saving screenshots to docs/test-evidence/.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { chromium } = require('playwright');

const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_PATH = path.join(ROOT_DIR, 'browser-extension');
const EVIDENCE_DIR = path.join(ROOT_DIR, 'docs', 'test-evidence');
const DEMO_RP_DIR = path.join(ROOT_DIR, 'demo-rp');
const PSQL_PATH = 'C:\\Program Files\\PostgreSQL\\18\\bin\\psql.exe';
const MVN_PATH = 'C:\\Program Files\\JetBrains\\IntelliJ IDEA 2025.3.2\\plugins\\maven\\lib\\maven3\\bin\\mvn.cmd';

const API_BASE = 'http://localhost:8080/api';
const DEMO_RP_URL = 'http://localhost:8081';
const PHISH_RP_URL = 'http://127.0.0.1:8081';

const RUN_ID = Date.now();
const TEST_EMAIL = `e2e.phase5.${RUN_ID}@aegiskey.test`;
const TEST_PASS = 'E2eAccount#2026!';
const MASTER_PASS = 'MasterVault#2026!';
const WRONG_MASTER_PASS = 'WrongMaster#2026!';
const DEMO_USER = 'dave@demo.local';

fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

const results = [];
function record(scenario, status, detail, screenshot = null) {
  results.push({ scenario, status, detail, screenshot });
  console.log(`[${status}] ${scenario}: ${detail}${screenshot ? ' (' + screenshot + ')' : ''}`);
}

function runPsql(sql) {
  return execFileSync(
    PSQL_PATH,
    ['-h', 'localhost', '-p', '5432', '-U', 'postgres', '-d', 'fido2_auth_db', '-t', '-A', '-c', sql],
    { env: { ...process.env, PGPASSWORD: process.env.DB_PASSWORD || 'Siliconlabs@11' }, encoding: 'utf8' }
  ).trim();
}

async function waitForHttp(url, timeoutMs = 45000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.status < 500) return true;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 600));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function launchExtensionProfile(label) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegiskey-e2e-${label}-`));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXT_PATH}`,
      `--load-extension=${EXT_PATH}`,
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });

  let sw = context.serviceWorkers()[0];
  if (!sw) {
    sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
  }
  const extId = new URL(sw.url()).host;
  return { context, userDataDir, extId };
}

async function signInExtensionPopup(context, extId) {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.waitForSelector('input[type="email"], button:has-text("Sign Out")', { timeout: 10000 });

  const emailInput = await popup.$('input[type="email"]');
  if (emailInput) {
    await emailInput.fill(TEST_EMAIL);
    await popup.fill('input[placeholder="Password"]', TEST_PASS);
    await popup.click('button:has-text("Sign In")');
    await popup.waitForSelector('button:has-text("Sign Out")', { timeout: 10000 });
  }
  return popup;
}

async function createTestUserAndVaultEntry() {
  const regRes = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      displayName: 'E2E Phase5 User',
      email: TEST_EMAIL,
      password: TEST_PASS,
      confirmPassword: TEST_PASS,
    }),
  });
  if (!regRes.ok) {
    throw new Error(`Failed to register E2E user: HTTP ${regRes.status}`);
  }
  const cookie = (regRes.headers.get('set-cookie') || '').split(';')[0];

  const siteRes = await fetch(`${API_BASE}/websites`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      websiteName: 'Demo Relying Party',
      websiteUrl: DEMO_RP_URL,
      allowedDomain: 'localhost',
      email: DEMO_USER,
      category: 'Work',
    }),
  });
  const site = await siteRes.json();
  if (site && site.id) {
    await fetch(`${API_BASE}/websites/${site.id}/credential/initiate`, {
      method: 'POST',
      headers: { Cookie: cookie },
    });
  }
  return { cookie, siteId: site?.id };
}

async function run() {
  let profile1 = null;
  let profile2 = null;
  let spawnedDemoRp = null;
  const { cookie, siteId } = await createTestUserAndVaultEntry();

  try {
    // =========================================================================
    // SCENARIO 1: Profile 1 sign in, create master password, register dave@demo.local
    // =========================================================================
    profile1 = await launchExtensionProfile('p1');
    const popup1 = await signInExtensionPopup(profile1.context, profile1.extId);

    // Create master password in popup
    await popup1.fill('input[placeholder*="Master password"]', MASTER_PASS);
    await popup1.fill('input[placeholder*="Confirm master password"]', MASTER_PASS);
    await popup1.click('button:has-text("Create Master Password")');
    await popup1.waitForSelector('text=Unlocked', { timeout: 15000 });

    const rpPage1 = await profile1.context.newPage();
    await rpPage1.goto(DEMO_RP_URL);
    await rpPage1.fill('#reg-username', DEMO_USER);
    await rpPage1.fill('#reg-display', 'Dave Demo');

    const approvalPromise1 = profile1.context.waitForEvent('page', { timeout: 15000 });
    await rpPage1.click('#register-form button[type="submit"]');
    const approval1 = await approvalPromise1;
    await approval1.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await approval1.click('#btn-approve');

    await rpPage1.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const loggedUser1 = await rpPage1.textContent('#session-user');
    await rpPage1.screenshot({ path: path.join(EVIDENCE_DIR, '01-profile1-register.png'), fullPage: true });

    await new Promise((r) => setTimeout(r, 1200));
    const dbCount1 = runPsql(
      `SELECT count(*) FROM vault_credentials vc JOIN users u ON vc.user_id = u.id WHERE u.email = '${TEST_EMAIL}';`
    );
    const s1Ok = loggedUser1.trim() === DEMO_USER && Number(dbCount1) === 1;
    record(
      'Scenario 1: Profile 1 register dave@demo.local & verify vault_credentials row',
      s1Ok ? 'PASS' : 'FAIL',
      `loggedUser=${loggedUser1.trim()}, vault_credentials_rows=${dbCount1}`,
      'docs/test-evidence/01-profile1-register.png'
    );

    // =========================================================================
    // SCENARIO 2: Log out & log in again -> confirm sign count increased
    // =========================================================================
    await rpPage1.click('#logout-btn');
    await rpPage1.waitForFunction(() => !document.getElementById('session-banner').classList.contains('visible'));

    const approvalPromise2 = profile1.context.waitForEvent('page', { timeout: 15000 });
    await rpPage1.click('#login-form button[type="submit"]');
    const approval2 = await approvalPromise2;
    await approval2.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await approval2.click('#btn-approve');

    await rpPage1.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const count2 = Number(await rpPage1.textContent('#session-count'));
    await rpPage1.screenshot({ path: path.join(EVIDENCE_DIR, '02-relogin-signcount.png'), fullPage: true });
    record(
      'Scenario 2: Log out & log in again, sign count increases',
      count2 >= 1 ? 'PASS' : 'FAIL',
      `signCount=${count2}`,
      'docs/test-evidence/02-relogin-signcount.png'
    );

    // =========================================================================
    // SCENARIO 3: Lock vault -> login -> wrong master password rejected, correct works
    // =========================================================================
    await popup1.bringToFront();
    await popup1.reload();
    await popup1.waitForSelector('button:has-text("Lock Vault")', { timeout: 10000 });
    await popup1.click('button:has-text("Lock Vault")');
    await popup1.waitForSelector('text=Locked', { timeout: 10000 });

    await rpPage1.bringToFront();
    await rpPage1.click('#logout-btn');
    await rpPage1.waitForFunction(() => !document.getElementById('session-banner').classList.contains('visible'));

    const approvalPromise3 = profile1.context.waitForEvent('page', { timeout: 15000 });
    await rpPage1.click('#login-form button[type="submit"]');
    const approval3 = await approvalPromise3;
    await approval3.waitForSelector('#vault-gate-password', { timeout: 10000 });

    // Wrong master password
    await approval3.fill('#vault-gate-password', WRONG_MASTER_PASS);
    await approval3.click('#vault-gate-submit');
    await approval3.waitForSelector('#vault-gate-error', { state: 'visible', timeout: 10000 });
    const wrongErrText = (await approval3.textContent('#vault-gate-error')).trim();
    const approveDisabledAfterWrong = await approval3.isDisabled('#btn-approve');
    await approval3.screenshot({ path: path.join(EVIDENCE_DIR, '03-locked-vault-unlock.png'), fullPage: true });

    // Correct master password
    await approval3.fill('#vault-gate-password', MASTER_PASS);
    await approval3.click('#vault-gate-submit');
    await approval3.waitForSelector('#btn-approve:not([disabled])', { timeout: 15000 });
    await approval3.click('#btn-approve');

    await rpPage1.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const count3 = Number(await rpPage1.textContent('#session-count'));
    record(
      'Scenario 3: Locked vault gate rejects wrong master password and succeeds with correct',
      wrongErrText === 'Incorrect master password.' && approveDisabledAfterWrong && count3 > count2 ? 'PASS' : 'FAIL',
      `wrongErr="${wrongErrText}", approveDisabled=${approveDisabledAfterWrong}, signCount=${count3}`,
      'docs/test-evidence/03-locked-vault-unlock.png'
    );

    // =========================================================================
    // SCENARIO 4 & 5: Brand new Profile 2 -> wrong password fails -> correct unlocks & logs in
    // =========================================================================
    profile2 = await launchExtensionProfile('p2');
    const popup2 = await signInExtensionPopup(profile2.context, profile2.extId);
    await popup2.waitForSelector('input[placeholder="Enter master password"]', { timeout: 15000 });

    // Scenario 5: Wrong master password on new profile
    await popup2.fill('input[placeholder="Enter master password"]', WRONG_MASTER_PASS);
    await popup2.click('button:has-text("Unlock Vault")');
    await popup2.waitForSelector('text=Incorrect master password.', { timeout: 10000 });
    await popup2.screenshot({ path: path.join(EVIDENCE_DIR, '05-wrong-master-password.png'), fullPage: true });
    record(
      'Scenario 5: Wrong master password on fresh Profile 2 fails generically',
      'PASS',
      'Displayed "Incorrect master password." without unlocking',
      'docs/test-evidence/05-wrong-master-password.png'
    );

    // Scenario 4: Correct master password unlocks synced passkey and logs into demo-rp
    await popup2.fill('input[placeholder="Enter master password"]', MASTER_PASS);
    await popup2.click('button:has-text("Unlock Vault")');
    await popup2.waitForSelector('text=Unlocked', { timeout: 15000 });

    const rpPage2 = await profile2.context.newPage();
    await rpPage2.goto(DEMO_RP_URL);
    const approvalPromise4 = profile2.context.waitForEvent('page', { timeout: 15000 });
    await rpPage2.click('#login-form button[type="submit"]');
    const approval4 = await approvalPromise4;
    await approval4.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await approval4.click('#btn-approve');

    await rpPage2.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const count4 = Number(await rpPage2.textContent('#session-count'));
    await rpPage2.screenshot({ path: path.join(EVIDENCE_DIR, '04-profile2-restore-login.png'), fullPage: true });
    record(
      'Scenario 4: Fresh Profile 2 syncs vault_meta & logs in as dave@demo.local',
      count4 > count3 ? 'PASS' : 'FAIL',
      `signCount=${count4}`,
      'docs/test-evidence/04-profile2-restore-login.png'
    );

    // =========================================================================
    // SCENARIO 6: Restart demo-rp and confirm dave@demo.local can still log in
    // =========================================================================
    try {
      execFileSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-Command',
          'Get-NetTCPConnection -LocalPort 8081 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }',
        ],
        { stdio: 'ignore' }
      );
    } catch {
      // ignore if already stopped
    }
    await new Promise((r) => setTimeout(r, 1500));

    spawnedDemoRp = spawn(
      'C:\\Program Files\\Java\\jdk-24\\bin\\java.exe',
      ['-jar', path.join(DEMO_RP_DIR, 'target', 'demo-rp-1.0.0.jar')],
      {
        cwd: DEMO_RP_DIR,
        stdio: 'ignore',
      }
    );
    await waitForHttp(DEMO_RP_URL, 60000);

    await rpPage2.goto(DEMO_RP_URL);
    const approvalPromise6 = profile2.context.waitForEvent('page', { timeout: 15000 });
    await rpPage2.click('#login-form button[type="submit"]');
    const approval6 = await approvalPromise6;
    await approval6.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await approval6.click('#btn-approve');

    await rpPage2.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const count6 = Number(await rpPage2.textContent('#session-count'));
    await rpPage2.screenshot({ path: path.join(EVIDENCE_DIR, '06-after-demorp-restart.png'), fullPage: true });
    record(
      'Scenario 6: Restart demo-rp and log in as dave@demo.local',
      count6 > count4 ? 'PASS' : 'FAIL',
      `signCount after restart=${count6}`,
      'docs/test-evidence/06-after-demorp-restart.png'
    );

    // =========================================================================
    // SCENARIO 7: Phishing check — http://127.0.0.1:8081 must NOT offer localhost passkey
    // =========================================================================
    const phishPage = await profile2.context.newPage();
    await phishPage.goto(PHISH_RP_URL);
    await phishPage.click('#login-form button[type="submit"]');
    await phishPage.waitForFunction(
      () => (document.getElementById('event-log')?.textContent || '').includes('Login error:'),
      { timeout: 10000 }
    );
    const phishLog = (await phishPage.textContent('#event-log')).trim().split('\n')[0];
    const phishLoggedIn = await phishPage.evaluate(() =>
      document.getElementById('session-banner').classList.contains('visible')
    );
    await phishPage.screenshot({ path: path.join(EVIDENCE_DIR, '07-phishing-127-blocked.png'), fullPage: true });
    record(
      'Scenario 7: Phishing check (http://127.0.0.1:8081 blocked from using localhost passkey)',
      !phishLoggedIn && phishLog.includes('Login error:') ? 'PASS' : 'FAIL',
      `loggedIn=${phishLoggedIn}, log="${phishLog}"`,
      'docs/test-evidence/07-phishing-127-blocked.png'
    );

    // =========================================================================
    // SCENARIO 8: Delete passkey through the extension, verify gone from DB & demo-rp login
    // =========================================================================
    await popup2.bringToFront();
    await popup2.reload();
    await popup2.waitForSelector('button:has-text("Delete")', { timeout: 10000 });
    await popup2.click('button:has-text("Delete")');
    await popup2.waitForSelector('text=Deleted passkey', { timeout: 10000 });
    await popup2.screenshot({ path: path.join(EVIDENCE_DIR, '08-delete-in-extension.png'), fullPage: true });

    await new Promise((r) => setTimeout(r, 1000));
    const dbCountAfterDelete = runPsql(
      `SELECT count(*) FROM vault_credentials vc JOIN users u ON vc.user_id = u.id WHERE u.email = '${TEST_EMAIL}';`
    );

    await rpPage2.bringToFront();
    await rpPage2.goto(DEMO_RP_URL);
    const approvalPromise8 = profile2.context.waitForEvent('page', { timeout: 15000 });
    await rpPage2.click('#login-form button[type="submit"]');
    const approval8 = await approvalPromise8;
    await approval8.waitForSelector('#no-cred-notice', { state: 'visible', timeout: 10000 });
    const approveDisabledAfterDelete = await approval8.isDisabled('#btn-approve');
    await approval8.click('#btn-cancel');

    record(
      'Scenario 8: Delete passkey through extension, gone from vault_credentials & login',
      Number(dbCountAfterDelete) === 0 && approveDisabledAfterDelete ? 'PASS' : 'FAIL',
      `vault_credentials_rows=${dbCountAfterDelete}, approveDisabledOnLogin=${approveDisabledAfterDelete}`,
      'docs/test-evidence/08-delete-in-extension.png'
    );

    // =========================================================================
    // SCENARIO 9: Website Vault entry shows Registered / Authentication Available & Last Used
    // =========================================================================
    const siteCheckRes = await fetch(`${API_BASE}/websites/${siteId}`, {
      headers: { Cookie: cookie },
    });
    const siteData = await siteCheckRes.json();
    const s9Ok =
      (siteData.credentialStatus === 'Registered' ||
        siteData.credentialStatus === 'Authentication Available') &&
      Boolean(siteData.credentialIdRef) &&
      Boolean(siteData.lastUsedAt);
    record(
      'Scenario 9: Website Vault entry shows Registered/Authentication Available & Last Used',
      s9Ok ? 'PASS' : 'FAIL',
      `credentialStatus=${siteData.credentialStatus}, hasRef=${Boolean(siteData.credentialIdRef)}, lastUsedAt=${siteData.lastUsedAt}`
    );
  } finally {
    if (profile1) {
      await profile1.context.close().catch(() => {});
      fs.rmSync(profile1.userDataDir, { recursive: true, force: true });
    }
    if (profile2) {
      await profile2.context.close().catch(() => {});
      fs.rmSync(profile2.userDataDir, { recursive: true, force: true });
    }
    if (spawnedDemoRp && spawnedDemoRp.pid) {
      try {
        process.kill(spawnedDemoRp.pid);
      } catch {
        // ignore
      }
    }
    // Cleanup ONLY our E2E test user
    try {
      runPsql(`DELETE FROM users WHERE email = '${TEST_EMAIL}';`);
      console.log(`Cleaned up E2E test user: ${TEST_EMAIL}`);
    } catch {
      // ignore
    }
  }

  console.log('\n=== E2E SUMMARY ===');
  console.table(results);
}

run().catch((err) => {
  console.error('E2E runner failed:', err);
  process.exit(1);
});
