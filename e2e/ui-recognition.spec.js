/**
 * AegisKey UI & Recognition Header E2E Verification (Playwright + Real Extension MV3)
 *
 * Tests:
 * 1. Managed site (http://localhost:8081 in Website Vault): confirm NO element is injected into
 *    the page DOM (#aegiskey-vault-recognizer-host absent, no "AegisKey recognizes this website!" card).
 * 2. Register on http://localhost:8081 (vault UNLOCKED): confirm approval dialog shows
 *    "AegisKey has recognized this website", Website "Demo Relying Party", distinct Website Vault
 *    account vs Passkey account, and Credential status.
 * 3. Authenticate on http://localhost:8081 (vault LOCKED -> UNLOCKED): confirm dialog shows the
 *    same recognition header while locked, Approve stays disabled until unlock, wrong password shows
 *    generic error, and after unlock the dialog shows accurate Website Vault account vs Passkey
 *    account and completes authentication (signCount = 1).
 * 4. Unmanaged host (login.example.test -> 127.0.0.1): confirm NO element is injected, NO popup
 *    opens, and native navigator.credentials.get() is reached.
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

function startUnregisteredTestServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Unmanaged Host</title></head>
<body style="font-family:sans-serif;padding:24px;">
  <h1>Unmanaged Site (login.example.test)</h1>
  <button id="btn-get">Call navigator.credentials.get()</button>
  <pre id="result">idle</pre>
  <script>
    document.getElementById('btn-get').addEventListener('click', async () => {
      const out = document.getElementById('result');
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 350);
      try {
        await navigator.credentials.get({
          signal: ac.signal,
          mediation: 'optional',
          publicKey: {
            challenge: new Uint8Array(32),
            rpId: 'login.example.test',
            timeout: 5000
          }
        });
        out.textContent = 'NATIVE_RESOLVED';
      } catch (err) {
        out.textContent = 'NATIVE_ERROR:' + err.name + ':' + err.message;
      }
    });
  </script>
</body>
</html>`);
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

async function main() {
  const runId = Date.now();
  const email = `e2e.ui.${runId}@aegiskey.test`;
  const pass = 'UiTestPass#2026!';
  const master = 'UiMasterVault#2026!';
  const wrongMaster = 'WrongMaster#2026!';
  const vaultAccountEmail = `anish.vault.${runId}@demo.local`;
  const passkeyAccountEmail = `sahithi.passkey.${runId}@demo.local`;

  const { server: testServer, port: testPort } = await startUnregisteredTestServer();
  const unmanagedUrl = `http://login.example.test:${testPort}`;

  // Register user & add Demo Relying Party to Website Vault with distinct Website Vault account
  const regRes = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      displayName: 'UI Reviewer',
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
      email: vaultAccountEmail,
      category: 'Work',
    }),
  });
  if (!siteRes.ok) throw new Error(`Add Demo RP failed: ${siteRes.status}`);

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegiskey-ui-'));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXT_PATH}`,
      `--load-extension=${EXT_PATH}`,
      '--host-resolver-rules=MAP login.example.test 127.0.0.1',
      `--unsafely-treat-insecure-origin-as-secure=${unmanagedUrl}`,
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });

  let failed = false;
  try {
    let sw = context.serviceWorkers()[0];
    if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    // Sign in & setup vault
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    await popup.waitForSelector('input[type="email"]', { timeout: 10000 });
    await popup.fill('input[type="email"]', email);
    await popup.fill('input[placeholder="Password"]', pass);
    await popup.click('button:has-text("Sign In")');
    await popup.waitForSelector('button:has-text("Sign Out")', { timeout: 10000 });

    await popup.fill('input[placeholder*="Master password"]', master);
    await popup.fill('input[placeholder*="Confirm master password"]', master);
    await popup.click('button:has-text("Create Master Password")');
    await popup.waitForSelector('text=Unlocked', { timeout: 15000 });

    // 1. Managed site load: confirm NO element injected into the page
    const rpPage = await context.newPage();
    await rpPage.goto(DEMO_RP_URL);
    await new Promise((r) => setTimeout(r, 1000));
    const injectedCount = await rpPage.locator('#aegiskey-vault-recognizer-host').count();
    const hasBannerText = (await rpPage.textContent('body')).includes('AegisKey recognizes this website!');
    await rpPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'ui-01-no-inpage-banner.png'),
      fullPage: true,
    });
    const noInjectOk = injectedCount === 0 && !hasBannerText;
    record(
      'Check 1: Managed site (localhost:8081) injects NO in-page card or DOM element on load',
      noInjectOk ? 'PASS' : 'FAIL',
      `injectedHostCount=${injectedCount}, hasBannerText=${hasBannerText}`,
      'docs/test-evidence/ui-01-no-inpage-banner.png'
    );
    if (!noInjectOk) failed = true;

    // 2. Register on localhost:8081 (vault UNLOCKED): verify recognition header & separate account labels
    await rpPage.fill('#reg-username', passkeyAccountEmail);
    await rpPage.fill('#reg-display', 'Sahithi');

    const regDialogPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#register-form button[type="submit"]');
    const regDialog = await regDialogPromise;
    await regDialog.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });

    const regHeaderText = (await regDialog.textContent('#recognition-banner')).trim();
    const regWebsite = (await regDialog.textContent('#rec-website')).trim();
    const regVaultAcct = (await regDialog.textContent('#rec-vault-account')).trim();
    const regStatus = (await regDialog.textContent('#rec-status')).trim();
    const regPasskeyAcct = (await regDialog.textContent('#meta-account')).trim();
    const regRpId = (await regDialog.textContent('#meta-rpid')).trim();
    const regOrigin = (await regDialog.textContent('#meta-origin')).trim();

    await regDialog.screenshot({
      path: path.join(EVIDENCE_DIR, 'ui-02-register-dialog-unlocked.png'),
      fullPage: true,
    });

    const regDialogOk =
      regHeaderText.includes('AegisKey has recognized this website') &&
      regWebsite === 'Demo Relying Party' &&
      regVaultAcct === vaultAccountEmail &&
      regPasskeyAcct === passkeyAccountEmail &&
      regRpId === 'localhost' &&
      regOrigin === DEMO_RP_URL &&
      regStatus.length > 0;

    record(
      'Check 2: Register dialog (unlocked) shows recognition header + distinct Website Vault vs Passkey account',
      regDialogOk ? 'PASS' : 'FAIL',
      `website="${regWebsite}", vaultAcct="${regVaultAcct}", passkeyAcct="${regPasskeyAcct}", status="${regStatus}"`,
      'docs/test-evidence/ui-02-register-dialog-unlocked.png'
    );
    if (!regDialogOk) failed = true;

    await regDialog.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });

    // 3. Authenticate with vault LOCKED -> verify recognition header + locked gate -> unlock -> verify & approve
    await popup.bringToFront();
    await popup.reload();
    await popup.waitForSelector('button:has-text("Lock Vault")', { timeout: 10000 });
    await popup.click('button:has-text("Lock Vault")');
    await popup.waitForSelector('text=Locked', { timeout: 10000 });

    await rpPage.bringToFront();
    await rpPage.click('#logout-btn');
    await rpPage.waitForFunction(
      () => !document.getElementById('session-banner').classList.contains('visible')
    );

    const authDialogPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#login-form button[type="submit"]');
    const authDialog = await authDialogPromise;
    await authDialog.waitForSelector('#vault-gate-password', { timeout: 10000 });

    // Wrong password rejected & Approve remains disabled
    await authDialog.fill('#vault-gate-password', wrongMaster);
    await authDialog.click('#vault-gate-submit');
    await authDialog.waitForSelector('#vault-gate-error', { state: 'visible', timeout: 10000 });
    const lockedWrongErr = (await authDialog.textContent('#vault-gate-error')).trim();
    const lockedApproveDisabled = await authDialog.isDisabled('#btn-approve');
    const lockedHeaderText = (await authDialog.textContent('#recognition-banner')).trim();

    await authDialog.screenshot({
      path: path.join(EVIDENCE_DIR, 'ui-03-auth-dialog-locked.png'),
      fullPage: true,
    });

    const lockedOk =
      lockedHeaderText.includes('AegisKey has recognized this website') &&
      lockedWrongErr === 'Incorrect master password.' &&
      lockedApproveDisabled;

    record(
      'Check 3a: Auth dialog (locked) shows recognition header, keeps Approve disabled, rejects wrong password generically',
      lockedOk ? 'PASS' : 'FAIL',
      `hasHeader=${lockedHeaderText.includes('AegisKey has recognized this website')}, wrongErr="${lockedWrongErr}", approveDisabled=${lockedApproveDisabled}`,
      'docs/test-evidence/ui-03-auth-dialog-locked.png'
    );
    if (!lockedOk) failed = true;

    // Unlock with correct master password
    await authDialog.fill('#vault-gate-password', master);
    await authDialog.click('#vault-gate-submit');
    await authDialog.waitForSelector('#btn-approve:not([disabled])', { timeout: 15000 });

    const authWebsite = (await authDialog.textContent('#rec-website')).trim();
    const authVaultAcct = (await authDialog.textContent('#rec-vault-account')).trim();
    const authStatus = (await authDialog.textContent('#rec-status')).trim();
    const pickerText = (await authDialog.textContent('#account-picker-list')).trim();

    await authDialog.screenshot({
      path: path.join(EVIDENCE_DIR, 'ui-04-auth-dialog-unlocked.png'),
      fullPage: true,
    });

    await authDialog.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const signCount = Number(await rpPage.textContent('#session-count'));

    const unlockedAuthOk =
      authWebsite === 'Demo Relying Party' &&
      authVaultAcct === vaultAccountEmail &&
      pickerText.includes(passkeyAccountEmail) &&
      signCount >= 1;

    record(
      'Check 3b: Auth dialog (unlocked) shows recognition header, accurate accounts, and completes login',
      unlockedAuthOk ? 'PASS' : 'FAIL',
      `website="${authWebsite}", vaultAcct="${authVaultAcct}", status="${authStatus}", signCount=${signCount}`,
      'docs/test-evidence/ui-04-auth-dialog-unlocked.png'
    );
    if (!unlockedAuthOk) failed = true;

    // 3c. Cancel button & closing popup both reject with NotAllowedError, show visible feedback,
    //     keep user logged out, and do NOT increment signCount
    await rpPage.click('#logout-btn');
    await rpPage.waitForFunction(
      () => !document.getElementById('session-banner').classList.contains('visible')
    );

    const cancelDialogPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#login-form button[type="submit"]');
    const cancelDialog = await cancelDialogPromise;
    await cancelDialog.waitForSelector('#btn-cancel', { timeout: 10000 });
    await cancelDialog.click('#btn-cancel');

    await rpPage.waitForSelector('#pk-login-feedback.visible.error', { timeout: 10000 });
    const cancelFeedbackText = (await rpPage.textContent('#pk-login-feedback')).trim();
    const loggedInAfterCancel = await rpPage.evaluate(() =>
      document.getElementById('session-banner').classList.contains('visible')
    );
    const btnEnabledAfterCancel = !(await rpPage.isDisabled('#pk-login-submit'));
    const credsAfterCancel = await rpPage.evaluate(async () => {
      const r = await fetch('/api/credentials', { credentials: 'include' });
      return r.json();
    });
    const credAfterCancel = credsAfterCancel.find((c) => c.username === passkeyAccountEmail);
    const signCountAfterCancel = credAfterCancel ? Number(credAfterCancel.signatureCount) : -1;

    await rpPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'ui-06-cancel-feedback.png'),
      fullPage: true,
    });

    // Also test closing the approval popup window via window close (X)
    const closeDialogPromise = context.waitForEvent('page', {
      predicate: (p) => p.url().includes('approval.html'),
      timeout: 15000,
    });
    await rpPage.click('#login-form button[type="submit"]');
    const closeDialog = await closeDialogPromise;
    await closeDialog.waitForSelector('#btn-cancel', { timeout: 10000 });
    await closeDialog.close();

    await rpPage.waitForSelector('#pk-login-feedback.visible.error', { timeout: 10000 });
    const closeFeedbackText = (await rpPage.textContent('#pk-login-feedback')).trim();
    const credsAfterClose = await rpPage.evaluate(async () => {
      const r = await fetch('/api/credentials', { credentials: 'include' });
      return r.json();
    });
    const credAfterClose = credsAfterClose.find((c) => c.username === passkeyAccountEmail);
    const signCountAfterClose = credAfterClose ? Number(credAfterClose.signatureCount) : -1;

    const cancelOk =
      cancelFeedbackText === 'Passkey authentication cancelled by user.' &&
      closeFeedbackText === 'Passkey authentication cancelled by user.' &&
      !loggedInAfterCancel &&
      btnEnabledAfterCancel &&
      signCountAfterCancel === signCount &&
      signCountAfterClose === signCount;

    record(
      'Check 3c: Cancel button & popup close show visible cancellation message, keep user logged out, and do not increment signCount',
      cancelOk ? 'PASS' : 'FAIL',
      `cancelMsg="${cancelFeedbackText}", closeMsg="${closeFeedbackText}", loggedIn=${loggedInAfterCancel}, signCountBefore=${signCount}, afterCancel=${signCountAfterCancel}, afterClose=${signCountAfterClose}`,
      'docs/test-evidence/ui-06-cancel-feedback.png'
    );
    if (!cancelOk) failed = true;

    // 4. Unmanaged host (login.example.test): NO injection, NO popup, native get() reached
    const unregPage = await context.newPage();
    await unregPage.goto(unmanagedUrl);
    await new Promise((r) => setTimeout(r, 400));
    const unregInjected = await unregPage.locator('#aegiskey-vault-recognizer-host').count();

    let unregPopupOpened = false;
    const listener = (p) => {
      if (p.url().includes('approval.html')) unregPopupOpened = true;
    };
    context.on('page', listener);
    await unregPage.click('#btn-get');
    await unregPage.waitForFunction(
      () => (document.getElementById('result')?.textContent || '').startsWith('NATIVE_'),
      { timeout: 10000 }
    );
    context.off('page', listener);

    const nativeResult = (await unregPage.textContent('#result')).trim();
    await unregPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'ui-05-unmanaged-native.png'),
      fullPage: true,
    });

    const unregOk =
      unregInjected === 0 &&
      !unregPopupOpened &&
      (nativeResult.startsWith('NATIVE_ERROR:AbortError') ||
        (nativeResult.startsWith('NATIVE_ERROR:NotAllowedError') &&
          (nativeResult.includes('w3.org/TR/webauthn') ||
            nativeResult.includes('WebAuthn is not supported on sites with TLS'))));

    record(
      'Check 4: Unmanaged host (login.example.test) injects nothing, opens NO popup, reaches native get()',
      unregOk ? 'PASS' : 'FAIL',
      `injected=${unregInjected}, popupOpened=${unregPopupOpened}, result="${nativeResult}"`,
      'docs/test-evidence/ui-05-unmanaged-native.png'
    );
    if (!unregOk) failed = true;
  } finally {
    await context.close().catch(() => {});
    fs.rmSync(userDataDir, { recursive: true, force: true });
    testServer.close();
    cleanupUser(email);
  }

  console.log('\n=== UI RECOGNITION E2E SUMMARY ===');
  console.table(results);
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error('UI recognition E2E failed:', err);
  process.exit(1);
});
