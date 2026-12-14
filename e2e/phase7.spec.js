/**
 * AegisKey Phase 7 — Independent End-to-End Verification Suite (Playwright + Real Chrome Extension MV3)
 *
 * Four completely independent scenarios (each creates its own fresh user and browser profile(s)
 * and cleans up its own temp profile and PostgreSQL rows):
 *
 * 1. Full Workflow:
 *    Dashboard login -> vault setup -> add Demo Relying Party in Website Vault -> click
 *    "Create Passkey" (Registration Pending + opens http://localhost:8081) -> register on
 *    http://localhost:8081 -> log out -> log in through extension -> confirm Dashboard
 *    shows Registered / Authentication Available and a populated Last Used timestamp.
 *
 * 2. Dashboard Delete -> Extension Drops on Next Sync:
 *    Register passkey on http://localhost:8081 -> delete passkey from Dashboard (My Passkeys)
 *    -> click "Sync Now" in extension popup -> confirm extension drops it (0 passkeys) ->
 *    confirm Demo RP login no longer offers it.
 *
 * 3. Fresh Profile Restore + Locked-Vault Gate + 127.0.0.1 Phishing Block:
 *    Profile A creates passkey -> Profile B restores with master password & logs in ->
 *    Lock vault -> wrong master password rejected, correct succeeds -> http://127.0.0.1:8081
 *    phishing attempt blocked.
 *
 * 4. Lookalike-Host Phishing Check (--host-resolver-rules):
 *    Launch Chromium with --host-resolver-rules=MAP localhost.evil.test 127.0.0.1 ->
 *    register passkey on genuine http://localhost:8081 -> visit http://localhost.evil.test:8081 ->
 *    attempt passkey login -> confirm AegisKey refuses the localhost passkey.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { chromium } = require('playwright');

const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_PATH = path.join(ROOT_DIR, 'browser-extension');
const EVIDENCE_DIR = path.join(ROOT_DIR, 'docs', 'test-evidence');
const PSQL_PATH = 'C:\\Program Files\\PostgreSQL\\18\\bin\\psql.exe';

const API_BASE = 'http://localhost:8080/api';
const DASHBOARD_URL = 'http://localhost:5173';
const DEMO_RP_URL = 'http://localhost:8081';
const PHISH_127_URL = 'http://127.0.0.1:8081';
const PHISH_LOOKALIKE_URL = 'http://localhost.evil.test:8081';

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

function cleanupUser(email) {
  try {
    runPsql(
      `DELETE FROM website_credentials WHERE user_id IN (SELECT id FROM users WHERE email = '${email}'); ` +
        `DELETE FROM website_vault WHERE user_id IN (SELECT id FROM users WHERE email = '${email}'); ` +
        `DELETE FROM vault_credentials WHERE user_id IN (SELECT id FROM users WHERE email = '${email}'); ` +
        `DELETE FROM vault_meta WHERE user_id IN (SELECT id FROM users WHERE email = '${email}'); ` +
        `DELETE FROM security_activity WHERE user_id IN (SELECT id FROM users WHERE email = '${email}'); ` +
        `DELETE FROM users WHERE email = '${email}';`
    );
  } catch {
    // ignore cleanup errors
  }
}

async function registerBackendUser(email, password, displayName, addDemoRpToVault = false) {
  const res = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      displayName,
      email,
      password,
      confirmPassword: password,
    }),
  });
  if (!res.ok) {
    throw new Error(`Failed to register ${email}: HTTP ${res.status}`);
  }
  if (addDemoRpToVault) {
    const cookie = (res.headers.get('set-cookie') || '').split(';')[0];
    const siteRes = await fetch(`${API_BASE}/websites`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        websiteName: 'Demo Relying Party',
        websiteUrl: DEMO_RP_URL,
        allowedDomain: 'localhost',
        email,
        category: 'Work',
      }),
    });
    if (!siteRes.ok) {
      throw new Error(`Failed to add Demo RP to Website Vault for ${email}: HTTP ${siteRes.status}`);
    }
  }
}

async function launchExtensionProfile(label, extraArgs = []) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegiskey-p7-${label}-`));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXT_PATH}`,
      `--load-extension=${EXT_PATH}`,
      '--no-first-run',
      '--no-default-browser-check',
      ...extraArgs,
    ],
  });

  let sw = context.serviceWorkers()[0];
  if (!sw) {
    sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
  }
  const extId = new URL(sw.url()).host;
  return { context, userDataDir, extId };
}

async function signInAndSetupVault(context, extId, email, password, masterPass) {
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.waitForSelector('input[type="email"], button:has-text("Sign Out")', { timeout: 10000 });
  const emailInput = await popup.$('input[type="email"]');
  if (emailInput) {
    await popup.fill('input[type="email"]', email);
    await popup.fill('input[placeholder="Password"]', password);
    await popup.click('button:has-text("Sign In")');
    await popup.waitForSelector('button:has-text("Sign Out")', { timeout: 10000 });
  }

  await popup.fill('input[placeholder*="Master password"]', masterPass);
  await popup.fill('input[placeholder*="Confirm master password"]', masterPass);
  await popup.click('button:has-text("Create Master Password")');
  await popup.waitForSelector('text=Unlocked', { timeout: 15000 });
  return popup;
}

// =============================================================================
// SCENARIO 1: Full Workflow (Dashboard login -> Vault setup -> Website Vault Create Passkey
//             -> Register on Demo RP -> Logout -> Login via Extension -> Dashboard Registered & Last Used)
// =============================================================================
async function runScenario1() {
  const email = `p7.s1.${Date.now()}@aegiskey.test`;
  const pass = 'Phase7S1#2026!';
  const master = 'MasterS1#2026!';
  const demoUser = `p7s1.${Date.now()}@demo.local`;

  await registerBackendUser(email, pass, 'Phase7 S1');
  const profile = await launchExtensionProfile('s1');
  try {
    // 1. Dashboard login (email + password)
    const dash = await profile.context.newPage();
    await dash.goto(`${DASHBOARD_URL}/login`);
    await dash.fill('#login-email', email);
    await dash.fill('#login-password', pass);
    await dash.click('button[type="submit"]');
    await dash.waitForSelector('text=Vault not set up', { timeout: 15000 });

    // 2. Vault setup in extension popup
    await signInAndSetupVault(profile.context, profile.extId, email, pass, master);

    // 3. Go to Website Vault, add Demo Relying Party, click Create Passkey
    await dash.bringToFront();
    await dash.click('button:has-text("Website Vault")');
    await dash.waitForSelector('button:has-text("Demo Relying Party")', { timeout: 10000 });
    await dash.click('button:has-text("Demo Relying Party")');
    await dash.fill('#vault-website-email', demoUser);
    await dash.click('button:has-text("+ Add Website")');
    await dash.waitForSelector(`text=${demoUser}`, { timeout: 10000 });

    // Click Create Passkey -> should mark Registration Pending and open http://localhost:8081
    const rpTabPromise = profile.context.waitForEvent('page', { timeout: 15000 });
    await dash.click('button:has-text("Create Passkey")');
    const rpPage = await rpTabPromise;
    await rpPage.waitForLoadState('domcontentloaded');

    await dash.waitForSelector('text=Registration Pending', { timeout: 10000 });

    // 4. Register on http://localhost:8081 through extension
    await rpPage.bringToFront();
    await rpPage.fill('#reg-username', demoUser);
    await rpPage.fill('#reg-display', 'Phase7 Full Flow');

    const regApprovalPromise = profile.context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#register-form button[type="submit"]');
    const regApproval = await regApprovalPromise;
    await regApproval.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await regApproval.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });

    // 5. Log out of Demo RP, then log in through extension
    await rpPage.click('#logout-btn');
    await rpPage.waitForFunction(
      () => !document.getElementById('session-banner').classList.contains('visible')
    );

    const loginApprovalPromise = profile.context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#login-form button[type="submit"]');
    const loginApproval = await loginApprovalPromise;
    await loginApproval.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await loginApproval.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const signCount = Number(await rpPage.textContent('#session-count'));

    // 6. Confirm Dashboard Website Vault card (not the quick-fill chip) shows Registered / Authentication Available and a real Last Used timestamp
    await new Promise((r) => setTimeout(r, 1500));
    await dash.bringToFront();
    await dash.reload();
    const siteCard = dash.locator('article.vault-site-card', { hasText: 'Demo Relying Party' }).first();
    await siteCard.waitFor({ state: 'visible', timeout: 15000 });
    const cardStatus = ((await siteCard.locator('.vault-status-pill').textContent()) || '').trim();
    const cardText = (await siteCard.textContent()) || '';
    const hasRegisteredOrAvailable =
      cardStatus === 'Registered' || cardStatus === 'Authentication Available';
    const hasLastUsed = cardText.includes('Last Used Date') && !cardText.includes('Never used');
    const dbLastUsed = runPsql(
      `SELECT count(*) FROM website_credentials wc JOIN users u ON wc.user_id = u.id WHERE u.email = '${email}' AND wc.last_used_at IS NOT NULL;`
    );

    await dash.screenshot({
      path: path.join(EVIDENCE_DIR, 'p7-01-full-workflow.png'),
      fullPage: true,
    });

    const ok = signCount >= 1 && hasRegisteredOrAvailable && hasLastUsed && Number(dbLastUsed) >= 1;
    record(
      'Scenario 1: Full Workflow (Dashboard -> Website Vault Create Passkey -> Register -> Login -> Registered & Last Used)',
      ok ? 'PASS' : 'FAIL',
      `signCount=${signCount}, cardStatus="${cardStatus}", hasLastUsed=${hasLastUsed}, dbLastUsedRows=${dbLastUsed}`,
      'docs/test-evidence/p7-01-full-workflow.png'
    );
    if (!ok) throw new Error('Scenario 1 assertion failed');
  } finally {
    await profile.context.close().catch(() => {});
    fs.rmSync(profile.userDataDir, { recursive: true, force: true });
    cleanupUser(email);
  }
}

// =============================================================================
// SCENARIO 2: Delete Passkey from Dashboard -> Extension Drops on Next Sync -> Demo RP Login No Longer Offers It
// =============================================================================
async function runScenario2() {
  const email = `p7.s2.${Date.now()}@aegiskey.test`;
  const pass = 'Phase7S2#2026!';
  const master = 'MasterS2#2026!';
  const demoUser = `p7s2.${Date.now()}@demo.local`;

  await registerBackendUser(email, pass, 'Phase7 S2', true);
  const profile = await launchExtensionProfile('s2');
  try {
    const popup = await signInAndSetupVault(profile.context, profile.extId, email, pass, master);

    // Register passkey on Demo RP
    const rpPage = await profile.context.newPage();
    await rpPage.goto(DEMO_RP_URL);
    await rpPage.fill('#reg-username', demoUser);
    await rpPage.fill('#reg-display', 'Phase7 Delete Sync');

    const regApprovalPromise = profile.context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#register-form button[type="submit"]');
    const regApproval = await regApprovalPromise;
    await regApproval.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await regApproval.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });

    // Log in to Dashboard -> My Passkeys -> Delete passkey
    const dash = await profile.context.newPage();
    await dash.goto(`${DASHBOARD_URL}/login`);
    await dash.fill('#login-email', email);
    await dash.fill('#login-password', pass);
    await dash.click('button[type="submit"]');
    await dash.waitForSelector('button:has-text("My Passkeys")', { timeout: 15000 });
    await dash.click('button:has-text("My Passkeys")');
    await dash.waitForSelector(`text=${demoUser}`, { timeout: 10000 });

    await dash.click('button:has-text("Delete")');
    await dash.waitForSelector('button:has-text("Confirm Delete")', { timeout: 5000 });
    await dash.click('button:has-text("Confirm Delete")');
    await dash.waitForSelector('text=No passkeys are stored in your vault yet', { timeout: 10000 });

    const dbCount = Number(
      runPsql(
        `SELECT count(*) FROM vault_credentials vc JOIN users u ON vc.user_id = u.id WHERE u.email = '${email}';`
      )
    );

    // Trigger next sync in extension popup -> confirm extension drops the credential
    await popup.bringToFront();
    await popup.reload();
    await popup.waitForSelector('button:has-text("Sync Now")', { timeout: 10000 });
    await popup.click('button:has-text("Sync Now")');
    await popup.waitForSelector('text=Vault synced with server.', { timeout: 10000 });
    await new Promise((r) => setTimeout(r, 500));
    const popupText = await popup.textContent('body');
    const extDropped = !popupText.includes(demoUser) && popupText.includes('0');

    // Log out of Demo RP and click Sign in with Passkey -> confirm Demo RP login no longer offers it
    await rpPage.bringToFront();
    await rpPage.click('#logout-btn');
    await rpPage.waitForFunction(
      () => !document.getElementById('session-banner').classList.contains('visible')
    );

    let approvalPopup = null;
    const popupListener = (p) => {
      if (p.url().includes('approval.html')) approvalPopup = p;
    };
    profile.context.on('page', popupListener);
    await rpPage.click('#login-form button[type="submit"]');
    await new Promise((r) => setTimeout(r, 2500));
    profile.context.off('page', popupListener);

    let offeredDeletedCred = false;
    if (approvalPopup && !approvalPopup.isClosed()) {
      const approvalText = await approvalPopup.textContent('body');
      offeredDeletedCred = approvalText.includes(demoUser);
      await approvalPopup.close().catch(() => {});
    }
    const loggedIn = await rpPage.evaluate(() =>
      document.getElementById('session-banner').classList.contains('visible')
    );

    await popup.bringToFront();
    await popup.screenshot({
      path: path.join(EVIDENCE_DIR, 'p7-02-dashboard-delete-sync.png'),
      fullPage: true,
    });

    const ok = dbCount === 0 && extDropped && !offeredDeletedCred && !loggedIn;
    record(
      'Scenario 2: Delete from Dashboard -> Extension drops on sync -> Demo RP no longer offers it',
      ok ? 'PASS' : 'FAIL',
      `dbCount=${dbCount}, extDropped=${extDropped}, offeredDeletedCred=${offeredDeletedCred}, loggedIn=${loggedIn}`,
      'docs/test-evidence/p7-02-dashboard-delete-sync.png'
    );
    if (!ok) throw new Error('Scenario 2 assertion failed');
  } finally {
    await profile.context.close().catch(() => {});
    fs.rmSync(profile.userDataDir, { recursive: true, force: true });
    cleanupUser(email);
  }
}

// =============================================================================
// SCENARIO 3: Fresh Profile Restore + Locked-Vault Gate + 127.0.0.1 Phishing Block
// =============================================================================
async function runScenario3() {
  const email = `p7.s3.${Date.now()}@aegiskey.test`;
  const pass = 'Phase7S3#2026!';
  const master = 'MasterS3#2026!';
  const wrongMaster = 'WrongMasterS3#2026!';
  const demoUser = `p7s3.${Date.now()}@demo.local`;

  await registerBackendUser(email, pass, 'Phase7 S3', true);
  const profileA = await launchExtensionProfile('s3a');
  let profileB = null;
  try {
    // Profile A: setup vault & register passkey
    await signInAndSetupVault(profileA.context, profileA.extId, email, pass, master);
    const rpA = await profileA.context.newPage();
    await rpA.goto(DEMO_RP_URL);
    await rpA.fill('#reg-username', demoUser);
    await rpA.fill('#reg-display', 'Phase7 Restore');
    const regApprPromise = profileA.context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpA.click('#register-form button[type="submit"]');
    const regAppr = await regApprPromise;
    await regAppr.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await regAppr.click('#btn-approve');
    await rpA.waitForSelector('#session-banner.visible', { timeout: 15000 });
    await new Promise((r) => setTimeout(r, 1000));

    // Profile B: fresh profile restores passkey with master password
    profileB = await launchExtensionProfile('s3b');
    const popupB = await profileB.context.newPage();
    await popupB.goto(`chrome-extension://${profileB.extId}/popup.html`);
    await popupB.fill('input[type="email"]', email);
    await popupB.fill('input[placeholder="Password"]', pass);
    await popupB.click('button:has-text("Sign In")');
    await popupB.waitForSelector('input[placeholder="Enter master password"]', { timeout: 15000 });

    await popupB.fill('input[placeholder="Enter master password"]', master);
    await popupB.click('button:has-text("Unlock Vault")');
    await popupB.waitForSelector('text=Unlocked', { timeout: 15000 });

    // Lock vault in Profile B to test locked-vault gate during login
    await popupB.click('button:has-text("Lock Vault")');
    await popupB.waitForSelector('text=Locked', { timeout: 10000 });

    const rpB = await profileB.context.newPage();
    await rpB.goto(DEMO_RP_URL);
    await rpB.bringToFront();
    const gatePromise = profileB.context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpB.click('#login-form button[type="submit"]');
    const gate = await gatePromise;
    await gate.waitForSelector('#vault-gate-password', { timeout: 10000 });

    // Wrong master password rejected
    await gate.fill('#vault-gate-password', wrongMaster);
    await gate.click('#vault-gate-submit');
    await gate.waitForSelector('#vault-gate-error', { state: 'visible', timeout: 10000 });
    const wrongErr = (await gate.textContent('#vault-gate-error')).trim();
    const disabledAfterWrong = await gate.isDisabled('#btn-approve');

    // Correct master password unlocks and logs in
    await gate.fill('#vault-gate-password', master);
    await gate.click('#vault-gate-submit');
    await gate.waitForSelector('#btn-approve:not([disabled])', { timeout: 15000 });
    await gate.click('#btn-approve');
    await rpB.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const loggedUserB = (await rpB.textContent('#session-user')).trim();
    const countB = Number(await rpB.textContent('#session-count'));
    await rpB.screenshot({
      path: path.join(EVIDENCE_DIR, 'p7-03-restore-locked-gate.png'),
      fullPage: true,
    });

    // 127.0.0.1 phishing check
    const phish127 = await profileB.context.newPage();
    await phish127.goto(PHISH_127_URL);
    await phish127.click('#login-form button[type="submit"]');
    await phish127.waitForFunction(
      () => (document.getElementById('event-log')?.textContent || '').includes('Login error:'),
      { timeout: 15000 }
    );
    const phish127Err = (await phish127.textContent('#event-log')).trim().split('\n')[0];
    const phish127LoggedIn = await phish127.evaluate(() =>
      document.getElementById('session-banner').classList.contains('visible')
    );
    await phish127.screenshot({
      path: path.join(EVIDENCE_DIR, 'p7-04-phishing-127.png'),
      fullPage: true,
    });

    const ok =
      wrongErr === 'Incorrect master password.' &&
      disabledAfterWrong &&
      loggedUserB === demoUser &&
      countB >= 1 &&
      !phish127LoggedIn &&
      phish127Err.includes('Login error:');

    record(
      'Scenario 3: Fresh Profile Restore + Locked-Vault Gate + 127.0.0.1 Phishing Block',
      ok ? 'PASS' : 'FAIL',
      `restoredUser=${loggedUserB}, signCount=${countB}, wrongErr="${wrongErr}", phish127Blocked=${!phish127LoggedIn} ("${phish127Err}")`,
      'docs/test-evidence/p7-03-restore-locked-gate.png, docs/test-evidence/p7-04-phishing-127.png'
    );
    if (!ok) throw new Error('Scenario 3 assertion failed');
  } finally {
    await profileA.context.close().catch(() => {});
    fs.rmSync(profileA.userDataDir, { recursive: true, force: true });
    if (profileB) {
      await profileB.context.close().catch(() => {});
      fs.rmSync(profileB.userDataDir, { recursive: true, force: true });
    }
    cleanupUser(email);
  }
}

// =============================================================================
// SCENARIO 4: Lookalike-Host Phishing Check (--host-resolver-rules=MAP localhost.evil.test 127.0.0.1)
// =============================================================================
async function runScenario4() {
  const email = `p7.s4.${Date.now()}@aegiskey.test`;
  const pass = 'Phase7S4#2026!';
  const master = 'MasterS4#2026!';
  const demoUser = `p7s4.${Date.now()}@demo.local`;

  await registerBackendUser(email, pass, 'Phase7 S4', true);
  const profile = await launchExtensionProfile('s4', [
    '--host-resolver-rules=MAP localhost.evil.test 127.0.0.1',
    '--unsafely-treat-insecure-origin-as-secure=http://localhost.evil.test:8081',
  ]);
  try {
    await signInAndSetupVault(profile.context, profile.extId, email, pass, master);

    // Register passkey on genuine http://localhost:8081
    const genuinePage = await profile.context.newPage();
    await genuinePage.goto(DEMO_RP_URL);
    await genuinePage.fill('#reg-username', demoUser);
    await genuinePage.fill('#reg-display', 'Phase7 Lookalike');
    const regApprPromise = profile.context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await genuinePage.click('#register-form button[type="submit"]');
    const regAppr = await regApprPromise;
    await regAppr.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await regAppr.click('#btn-approve');
    await genuinePage.waitForSelector('#session-banner.visible', { timeout: 15000 });

    // Visit lookalike host http://localhost.evil.test:8081 (mapped to 127.0.0.1)
    const evilPage = await profile.context.newPage();
    await evilPage.goto(PHISH_LOOKALIKE_URL);

    let approvalOpened = false;
    const pageListener = (p) => {
      if (p.url().includes('approval.html')) approvalOpened = true;
    };
    profile.context.on('page', pageListener);

    await evilPage.click('#login-form button[type="submit"]');
    await evilPage.waitForFunction(
      () => (document.getElementById('event-log')?.textContent || '').includes('Login error:'),
      { timeout: 15000 }
    );
    profile.context.off('page', pageListener);

    const evilErr = (await evilPage.textContent('#event-log')).trim().split('\n')[0];
    const evilLoggedIn = await evilPage.evaluate(() =>
      document.getElementById('session-banner').classList.contains('visible')
    );

    await evilPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'p7-05-phishing-lookalike.png'),
      fullPage: true,
    });

    const ok = !evilLoggedIn && !approvalOpened && evilErr.includes('Login error:');
    record(
      'Scenario 4: Lookalike-Host Phishing (localhost.evil.test -> 127.0.0.1) refused by AegisKey',
      ok ? 'PASS' : 'FAIL',
      `evilOrigin=${PHISH_LOOKALIKE_URL}, approvalOpened=${approvalOpened}, loggedIn=${evilLoggedIn}, error="${evilErr}"`,
      'docs/test-evidence/p7-05-phishing-lookalike.png'
    );
    if (!ok) throw new Error('Scenario 4 assertion failed');
  } finally {
    await profile.context.close().catch(() => {});
    fs.rmSync(profile.userDataDir, { recursive: true, force: true });
    cleanupUser(email);
  }
}

async function main() {
  let failed = false;
  for (const fn of [runScenario1, runScenario2, runScenario3, runScenario4]) {
    try {
      await fn();
    } catch (err) {
      failed = true;
      console.error('Scenario error:', err.message);
    }
  }

  console.log('\n=== PHASE 7 INDEPENDENT E2E SUMMARY ===');
  console.table(results);
  if (failed) {
    process.exit(1);
  }
}

main();
