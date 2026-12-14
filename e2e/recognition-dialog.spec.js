/**
 * AegisKey Automatic Recognition Dialog E2E Verification (Playwright + Real Extension MV3)
 *
 * Tests:
 * 1. Visit http://localhost:8081 with a stored credential (vault unlocked):
 *    confirm recognition dialog opens ONCE with "AegisKey has recognized this website",
 *    Website "Demo Relying Party", Account, and NO Approve button; reload page -> confirm NO second dialog.
 * 2. Locked vault flow: lock vault, clear cooldown, revisit http://localhost:8081 ->
 *    recognition dialog opens with master password field -> wrong password shows
 *    "Incorrect master password." -> correct password unlocks & shows
 *    "Vault unlocked. Click Sign in with passkey on the page." -> click Authenticate ->
 *    confirm approval dialog does NOT ask for master password again and completes login.
 * 3. Unregistered host (login.example.test): nothing opens.
 * 4. Global toggle OFF in toolbar popup: clear cooldown, visit http://localhost:8081 -> nothing opens.
 * 5. "Don't show again for this site": re-enable global toggle, open dialog, check checkbox,
 *    clear cooldown, revisit http://localhost:8081 -> nothing opens.
 */

const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { chromium } = require('playwright');

const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_PATH = path.join(ROOT_DIR, 'browser-extension');
const EVIDENCE_DIR = path.join(ROOT_DIR, 'docs', 'test-evidence');
const PSQL_PATH = 'C:\\Program Files\\PostgreSQL\\18\\bin\\psql.exe';

const API_BASE = 'http://localhost:8080/api';
const DEMO_RP_URL = 'http://localhost:8081';

fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

const results = [];
function record(check, status, detail, screenshot = null) {
  results.push({ check, status, detail, screenshot });
  console.log(`[${status}] ${check}: ${detail}${screenshot ? ' (' + screenshot + ')' : ''}`);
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
    // ignore
  }
}

function startUnregisteredServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><h1>Unregistered Host</h1></body></html>');
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

async function clearRecognitionCooldown(sw) {
  await sw.evaluate(() => chrome.storage.local.remove(['aegis_recognition_cooldown_v1']));
}

async function waitForOptionalPopup(context, urlPart, waitMs = 2200) {
  let found = null;
  const listener = (p) => {
    if (p.url().includes(urlPart)) found = p;
  };
  context.on('page', listener);
  await new Promise((r) => setTimeout(r, waitMs));
  context.off('page', listener);
  return found;
}

async function main() {
  const runId = Date.now();
  const email = `e2e.rec.${runId}@aegiskey.test`;
  const pass = 'RecTestPass#2026!';
  const master = 'RecMasterVault#2026!';
  const wrongMaster = 'WrongMaster#2026!';
  const demoUser = `recuser.${runId}@demo.local`;

  const { server: unregServer, port: unregPort } = await startUnregisteredServer();
  const unregUrl = `http://login.example.test:${unregPort}`;

  // Register user & add Demo Relying Party to Website Vault
  const regRes = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      displayName: 'Recognition Reviewer',
      email,
      password: pass,
      confirmPassword: pass,
    }),
  });
  if (!regRes.ok) throw new Error(`Register failed: ${regRes.status}`);
  const cookie = (regRes.headers.get('set-cookie') || '').split(';')[0];

  const siteRes = await fetch(`${API_BASE}/websites`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      websiteName: 'Demo Relying Party',
      websiteUrl: DEMO_RP_URL,
      allowedDomain: 'localhost',
      email: demoUser,
      category: 'Work',
    }),
  });
  if (!siteRes.ok) throw new Error(`Add Demo RP failed: ${siteRes.status}`);

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegiskey-rec-'));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXT_PATH}`,
      `--load-extension=${EXT_PATH}`,
      '--host-resolver-rules=MAP login.example.test 127.0.0.1',
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });

  let failed = false;
  try {
    let sw = context.serviceWorkers()[0];
    if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    // Sign in & setup vault in extension popup
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    await popup.waitForSelector('input[type="email"]', { timeout: 10000 });
    await new Promise((r) => setTimeout(r, 600));
    await popup.fill('input[type="email"]', email);
    await popup.fill('input[placeholder="Password"]', pass);
    await popup.click('button:has-text("Sign In")');
    await popup.waitForSelector('button:has-text("Sign Out")', { timeout: 15000 });

    await popup.fill('input[placeholder*="Master password"]', master);
    await popup.fill('input[placeholder*="Confirm master password"]', master);
    await popup.click('button:has-text("Create Master Password")');
    await popup.waitForSelector('text=Unlocked', { timeout: 15000 });

    // First visit localhost:8081 with NO stored credential -> NO recognition dialog should open
    const rpPage = await context.newPage();
    await rpPage.bringToFront();
    const noCredDialogPromise = waitForOptionalPopup(context, 'recognition.html', 2000);
    await rpPage.goto(DEMO_RP_URL);
    const noCredDialog = await noCredDialogPromise;

    // Register a passkey on localhost:8081 so a stored credential now exists
    await rpPage.fill('#reg-username', demoUser);
    await rpPage.fill('#reg-display', 'Recognition User');
    const regApprPromise = context.waitForEvent('page', { timeout: 15000 });
    await rpPage.click('#register-form button[type="submit"]');
    const regAppr = await regApprPromise;
    await regAppr.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await regAppr.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });
    await rpPage.click('#logout-btn');
    await rpPage.waitForFunction(
      () => !document.getElementById('session-banner').classList.contains('visible')
    );

    // 1. Revisit http://localhost:8081 with stored credential -> recognition dialog opens ONCE; reload -> NO second dialog
    await clearRecognitionCooldown(sw);
    await rpPage.bringToFront();
    const recDialogPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('recognition.html'),
      timeout: 15000,
    });
    await rpPage.goto(DEMO_RP_URL);
    const recDialog = await recDialogPromise;
    await recDialog.waitForSelector('#recognition-banner', { timeout: 10000 });

    const recHeader = (await recDialog.textContent('#recognition-banner')).trim();
    const recWebsite = (await recDialog.textContent('#rec-website')).trim();
    const recAccount = (await recDialog.textContent('#rec-account')).trim();
    const hasApproveBtn = (await recDialog.locator('#btn-approve, button:has-text("Approve")').count()) > 0;

    await recDialog.screenshot({
      path: path.join(EVIDENCE_DIR, 'rec-01-auto-dialog-once.png'),
      fullPage: true,
    });
    await recDialog.click('#rec-btn-close');

    // Reload within 10-minute cooldown -> NO second dialog
    await rpPage.bringToFront();
    const reloadDialogPromise = waitForOptionalPopup(context, 'recognition.html', 2200);
    await rpPage.reload();
    const reloadDialog = await reloadDialogPromise;

    const check1Ok =
      noCredDialog === null &&
      recHeader.includes('AegisKey has recognized this website') &&
      recWebsite === 'Demo Relying Party' &&
      recAccount === demoUser &&
      !hasApproveBtn &&
      reloadDialog === null;

    record(
      'Check 1: Auto recognition dialog opens once (with stored cred), no Approve btn, no reopen on reload',
      check1Ok ? 'PASS' : 'FAIL',
      `noCredPopup=${noCredDialog !== null}, website="${recWebsite}", account="${recAccount}", hasApprove=${hasApproveBtn}, reopenedOnReload=${reloadDialog !== null}`,
      'docs/test-evidence/rec-01-auto-dialog-once.png'
    );
    if (!check1Ok) failed = true;

    // 2. Locked vault: unlock inside recognition dialog -> click Authenticate -> approval dialog does NOT ask for master password again
    await popup.bringToFront();
    await popup.reload();
    await popup.waitForSelector('button:has-text("Lock Vault")', { timeout: 10000 });
    await popup.click('button:has-text("Lock Vault")');
    await popup.waitForSelector('text=Locked', { timeout: 10000 });

    await clearRecognitionCooldown(sw);
    await rpPage.bringToFront();
    const lockedRecPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('recognition.html'),
      timeout: 15000,
    });
    await rpPage.goto(DEMO_RP_URL);
    const lockedRec = await lockedRecPromise;
    await lockedRec.waitForSelector('#rec-vault-password', { timeout: 10000 });

    // Wrong password shows generic error
    await lockedRec.fill('#rec-vault-password', wrongMaster);
    await lockedRec.click('#rec-vault-unlock');
    await lockedRec.waitForSelector('#rec-error', { state: 'visible', timeout: 10000 });
    const recWrongErr = (await lockedRec.textContent('#rec-error')).trim();

    // Correct password unlocks & shows unlocked message
    await lockedRec.fill('#rec-vault-password', master);
    await lockedRec.click('#rec-vault-unlock');
    await lockedRec.waitForSelector('#rec-unlocked-notice', { state: 'visible', timeout: 15000 });
    const unlockedMsg = (await lockedRec.textContent('#rec-unlocked-notice')).trim();
    await lockedRec.screenshot({
      path: path.join(EVIDENCE_DIR, 'rec-02-locked-unlock.png'),
      fullPage: true,
    });

    // Click Authenticate on Demo RP -> approval dialog must open ALREADY UNLOCKED (no master password gate)
    await rpPage.bringToFront();
    const authApprPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#login-form button[type="submit"]');
    const authAppr = await authApprPromise;
    await authAppr.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    const gateVisible = await authAppr.isVisible('#vault-gate-wrap');
    await authAppr.screenshot({
      path: path.join(EVIDENCE_DIR, 'rec-03-approval-already-unlocked.png'),
      fullPage: true,
    });
    await authAppr.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const signCount = Number(await rpPage.textContent('#session-count'));

    const check2Ok =
      recWrongErr === 'Incorrect master password.' &&
      unlockedMsg.includes('Vault unlocked. Click Sign in with passkey on the page.') &&
      !gateVisible &&
      signCount >= 1;

    record(
      'Check 2: Locked vault unlocks in recognition dialog; subsequent approval dialog does not re-ask master password',
      check2Ok ? 'PASS' : 'FAIL',
      `wrongErr="${recWrongErr}", unlockedMsg="${unlockedMsg}", approvalGateVisible=${gateVisible}, signCount=${signCount}`,
      'docs/test-evidence/rec-02-locked-unlock.png, docs/test-evidence/rec-03-approval-already-unlocked.png'
    );
    if (!check2Ok) failed = true;

    // 3. Unregistered host: nothing opens
    const unregPage = await context.newPage();
    await unregPage.bringToFront();
    const unregDialogPromise = waitForOptionalPopup(context, 'recognition.html', 2000);
    await unregPage.goto(unregUrl);
    const unregDialog = await unregDialogPromise;
    const check3Ok = unregDialog === null;
    record(
      'Check 3: Unregistered host (login.example.test) opens NO recognition dialog',
      check3Ok ? 'PASS' : 'FAIL',
      `dialogOpened=${unregDialog !== null}`
    );
    if (!check3Ok) failed = true;

    // 4. Global toggle OFF in toolbar popup -> nothing opens
    await popup.bringToFront();
    await popup.reload();
    await popup.waitForSelector('#toggle-recognition-dialog', { timeout: 10000 });
    await popup.uncheck('#toggle-recognition-dialog');
    await new Promise((r) => setTimeout(r, 400));
    await popup.screenshot({
      path: path.join(EVIDENCE_DIR, 'rec-04-toggle-off.png'),
      fullPage: true,
    });

    await clearRecognitionCooldown(sw);
    await rpPage.bringToFront();
    const toggleOffDialogPromise = waitForOptionalPopup(context, 'recognition.html', 2200);
    await rpPage.reload();
    const toggleOffDialog = await toggleOffDialogPromise;
    const check4Ok = toggleOffDialog === null;
    record(
      'Check 4: Global toggle OFF prevents recognition dialog on saved site',
      check4Ok ? 'PASS' : 'FAIL',
      `dialogOpened=${toggleOffDialog !== null}`,
      'docs/test-evidence/rec-04-toggle-off.png'
    );
    if (!check4Ok) failed = true;

    // 5. Re-enable global toggle -> open dialog -> check "Don't show again for this site" -> clear cooldown -> nothing opens
    await popup.bringToFront();
    await popup.check('#toggle-recognition-dialog');
    await new Promise((r) => setTimeout(r, 400));

    await clearRecognitionCooldown(sw);
    await rpPage.bringToFront();
    const suppDialogPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('recognition.html'),
      timeout: 15000,
    });
    await rpPage.reload();
    const suppDialog = await suppDialogPromise;
    await suppDialog.waitForSelector('#rec-dont-show', { timeout: 10000 });
    await suppDialog.check('#rec-dont-show');
    await new Promise((r) => setTimeout(r, 400));
    await suppDialog.screenshot({
      path: path.join(EVIDENCE_DIR, 'rec-05-dont-show-again.png'),
      fullPage: true,
    });
    await suppDialog.click('#rec-btn-close');

    await clearRecognitionCooldown(sw);
    await rpPage.bringToFront();
    const afterSuppressPromise = waitForOptionalPopup(context, 'recognition.html', 2200);
    await rpPage.reload();
    const afterSuppressDialog = await afterSuppressPromise;
    const check5Ok = afterSuppressDialog === null;
    record(
      'Check 5: "Don\'t show again for this site" suppresses future recognition dialogs for that domain',
      check5Ok ? 'PASS' : 'FAIL',
      `dialogOpenedAfterSuppress=${afterSuppressDialog !== null}`,
      'docs/test-evidence/rec-05-dont-show-again.png'
    );
    if (!check5Ok) failed = true;
  } finally {
    await context.close().catch(() => {});
    fs.rmSync(userDataDir, { recursive: true, force: true });
    unregServer.close();
    cleanupUser(email);
  }

  console.log('\n=== AUTOMATIC RECOGNITION DIALOG E2E SUMMARY ===');
  console.table(results);
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error('Recognition dialog E2E failed:', err);
  process.exit(1);
});
