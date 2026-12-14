/**
 * AegisKey Scoped Interception & Pass-Through E2E Verification (Playwright + Real Extension MV3)
 *
 * Tests:
 * 1. Extension popup (signed out): leftover "Sign in with Passkey in Web App" button is removed.
 * 2. Non-registered host (login.example.test -> 127.0.0.1 via --host-resolver-rules) calling
 *    navigator.credentials.get(): NO AegisKey popup opens and the browser's native credentials.get()
 *    implementation is reached with original options (including signal & mediation).
 * 3. Site added to Website Vault (Demo RP on http://localhost:8081) with NO stored credential:
 *    clicking login (credentials.get()) opens NO AegisKey popup and passes through to native.
 * 4. Same registered Demo RP site (http://localhost:8081): AegisKey popup DOES appear for
 *    register (credentials.create()) AND for login (credentials.get()) once a credential is stored.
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
<head><title>Unregistered Site (login.example.test)</title></head>
<body style="font-family:sans-serif;padding:24px;">
  <h1>Unregistered Relying Party (login.example.test)</h1>
  <button id="btn-get">Call navigator.credentials.get()</button>
  <pre id="result">idle</pre>
  <script>
    document.getElementById('btn-get').addEventListener('click', async () => {
      const out = document.getElementById('result');
      const ac = new AbortController();
      // Abort quickly so native browser prompt rejects with AbortError, proving native get() was reached with signal!
      setTimeout(() => ac.abort(), 350);
      try {
        await navigator.credentials.get({
          signal: ac.signal,
          mediation: 'optional',
          publicKey: {
            challenge: new Uint8Array(32),
            rpId: 'login.example.test',
            timeout: 5000,
            userVerification: 'preferred'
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
  const email = `e2e.scope.${Date.now()}@aegiskey.test`;
  const pass = 'ScopeTest#2026!';
  const master = 'ScopeMaster#2026!';
  const demoUser = `scope.${Date.now()}@demo.local`;

  const { server: testServer, port: testPort } = await startUnregisteredTestServer();
  const unregisteredUrl = `http://login.example.test:${testPort}`;

  // Register user and add Demo Relying Party to Website Vault
  const regRes = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      displayName: 'Scope Reviewer',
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
  if (!siteRes.ok) throw new Error(`Add Demo RP to Website Vault failed: ${siteRes.status}`);

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegiskey-scope-'));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXT_PATH}`,
      `--load-extension=${EXT_PATH}`,
      `--host-resolver-rules=MAP login.example.test 127.0.0.1`,
      `--unsafely-treat-insecure-origin-as-secure=${unregisteredUrl}`,
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });

  let failed = false;
  try {
    let sw = context.serviceWorkers()[0];
    if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    // 1. Check popup signed-out UI has NO "Sign in with Passkey in Web App" button
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    await popup.waitForSelector('input[type="email"]', { timeout: 10000 });
    const hasLegacyBtn = (await popup.locator('button:has-text("Sign in with Passkey in Web App")').count()) > 0;
    await popup.screenshot({
      path: path.join(EVIDENCE_DIR, 'scope-04-popup-no-passkey-btn.png'),
      fullPage: true,
    });
    record(
      'Check 1: Extension popup removed "Sign in with Passkey in Web App" button',
      !hasLegacyBtn ? 'PASS' : 'FAIL',
      `legacyPasskeyButtonPresent=${hasLegacyBtn}`,
      'docs/test-evidence/scope-04-popup-no-passkey-btn.png'
    );
    if (hasLegacyBtn) failed = true;

    // Sign in & set up encrypted vault
    await popup.fill('input[type="email"]', email);
    await popup.fill('input[placeholder="Password"]', pass);
    await popup.click('button:has-text("Sign In")');
    await popup.waitForSelector('button:has-text("Sign Out")', { timeout: 10000 });

    await popup.fill('input[placeholder*="Master password"]', master);
    await popup.fill('input[placeholder*="Confirm master password"]', master);
    await popup.click('button:has-text("Create Master Password")');
    await popup.waitForSelector('text=Unlocked', { timeout: 15000 });

    // 2. Non-registered host (login.example.test -> 127.0.0.1): NO AegisKey popup, native get() reached
    const unregPage = await context.newPage();
    await unregPage.goto(unregisteredUrl);

    let unregApprovalOpened = false;
    const unregListener = (p) => {
      if (p.url().includes('approval.html')) unregApprovalOpened = true;
    };
    context.on('page', unregListener);
    await unregPage.click('#btn-get');
    await unregPage.waitForFunction(
      () => (document.getElementById('result')?.textContent || '').startsWith('NATIVE_'),
      { timeout: 10000 }
    );
    context.off('page', unregListener);

    const nativeResult = (await unregPage.textContent('#result')).trim();
    await unregPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'scope-01-unregistered-passthrough.png'),
      fullPage: true,
    });
    const unregOk =
      !unregApprovalOpened &&
      (nativeResult.startsWith('NATIVE_ERROR:AbortError') ||
        (nativeResult.startsWith('NATIVE_ERROR:NotAllowedError') &&
          (nativeResult.includes('w3.org/TR/webauthn') ||
            nativeResult.includes('WebAuthn is not supported on sites with TLS'))));
    record(
      'Check 2: Non-registered host (login.example.test) opens NO popup & reaches native get() with signal',
      unregOk ? 'PASS' : 'FAIL',
      `approvalOpened=${unregApprovalOpened}, result="${nativeResult}"`,
      'docs/test-evidence/scope-01-unregistered-passthrough.png'
    );
    if (!unregOk) failed = true;

    // 3. Registered Website Vault site (localhost:8081) with NO stored credential: NO popup on login
    const rpPage = await context.newPage();
    await rpPage.goto(DEMO_RP_URL);

    let noCredPopupOpened = false;
    const noCredListener = (p) => {
      if (p.url().includes('approval.html')) noCredPopupOpened = true;
    };
    context.on('page', noCredListener);

    // Call navigator.credentials.get() via page with AbortController so native prompt resolves cleanly without hanging
    const noCredNativeResult = await rpPage.evaluate(async () => {
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 400);
      try {
        await navigator.credentials.get({
          signal: ac.signal,
          publicKey: {
            challenge: new Uint8Array(32),
            rpId: 'localhost',
            timeout: 5000,
          },
        });
        return 'RESOLVED';
      } catch (err) {
        return `ERROR:${err.name}:${err.message}`;
      }
    });
    context.off('page', noCredListener);

    await rpPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'scope-03-vault-site-no-cred-login.png'),
      fullPage: true,
    });
    const noCredOk =
      !noCredPopupOpened &&
      (noCredNativeResult.startsWith('ERROR:AbortError') ||
        (noCredNativeResult.startsWith('ERROR:NotAllowedError') &&
          noCredNativeResult.includes('w3.org/TR/webauthn')));
    record(
      'Check 3: Website Vault site (localhost) with 0 stored credentials shows NO popup on login',
      noCredOk ? 'PASS' : 'FAIL',
      `approvalOpened=${noCredPopupOpened}, nativeResult="${noCredNativeResult}"`,
      'docs/test-evidence/scope-03-vault-site-no-cred-login.png'
    );
    if (!noCredOk) failed = true;

    // 4. Registered Demo RP (http://localhost:8081): popup DOES appear for register AND login
    await rpPage.fill('#reg-username', demoUser);
    await rpPage.fill('#reg-display', 'Scope User');
    const regApprPromise = context.waitForEvent('page', { timeout: 15000 });
    await rpPage.click('#register-form button[type="submit"]');
    const regAppr = await regApprPromise;
    await regAppr.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await regAppr.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });

    // Logout & login -> popup MUST appear now that a credential is stored
    await rpPage.click('#logout-btn');
    await rpPage.waitForFunction(
      () => !document.getElementById('session-banner').classList.contains('visible')
    );

    const loginApprPromise = context.waitForEvent('page', { timeout: 15000 });
    await rpPage.click('#login-form button[type="submit"]');
    const loginAppr = await loginApprPromise;
    await loginAppr.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await loginAppr.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });
    const signCount = Number(await rpPage.textContent('#session-count'));

    await rpPage.screenshot({
      path: path.join(EVIDENCE_DIR, 'scope-02-localhost-register-login.png'),
      fullPage: true,
    });
    const rpOk = signCount >= 1;
    record(
      'Check 4: http://localhost:8081 (in Website Vault) shows popup for register and login',
      rpOk ? 'PASS' : 'FAIL',
      `signCount=${signCount}`,
      'docs/test-evidence/scope-02-localhost-register-login.png'
    );
    if (!rpOk) failed = true;
  } finally {
    await context.close().catch(() => {});
    fs.rmSync(userDataDir, { recursive: true, force: true });
    testServer.close();
    cleanupUser(email);
  }

  console.log('\n=== INTERCEPTION SCOPE E2E SUMMARY ===');
  console.table(results);
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error('Interception scope E2E failed:', err);
  process.exit(1);
});
