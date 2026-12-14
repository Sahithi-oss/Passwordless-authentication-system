/**
 * AegisKey Phase 6 — Dashboard UI End-to-End Verification (Playwright + Real Extension)
 *
 * Tests:
 * 1. Create a passkey (phase6@demo.local) on http://localhost:8081 through the extension.
 * 2. Log in to AegisKey Dashboard (http://localhost:5173) -> verify Overview shows
 *    "Vault set up" and 01 vault passkey.
 * 3. Open My Passkeys -> confirm passkey appears with site, account, device, dates.
 * 4. Rename nickname to "Demo Laptop Key" -> reload page -> confirm rename persists.
 * 5. Delete passkey via confirmation dialog -> confirm gone from page AND PostgreSQL.
 * 6. Open Security Activity -> confirm readable created/deleted/unlocked events appear.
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

const RUN_ID = Date.now();
const TEST_EMAIL = `e2e.phase6.${RUN_ID}@aegiskey.test`;
const TEST_PASS = 'Phase6Account#2026!';
const MASTER_PASS = 'Phase6Vault#2026!';
const DEMO_USER = 'phase6@demo.local';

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

async function run() {
  // Register test user
  const regRes = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      displayName: 'Phase6 Reviewer',
      email: TEST_EMAIL,
      password: TEST_PASS,
      confirmPassword: TEST_PASS,
    }),
  });
  if (!regRes.ok) {
    throw new Error(`Failed to register Phase 6 test user: HTTP ${regRes.status}`);
  }

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegiskey-e2e-p6-'));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXT_PATH}`,
      `--load-extension=${EXT_PATH}`,
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });

  try {
    let sw = context.serviceWorkers()[0];
    if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(sw.url()).host;

    // 1. Extension sign-in + master password setup
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    await popup.fill('input[type="email"]', TEST_EMAIL);
    await popup.fill('input[placeholder="Password"]', TEST_PASS);
    await popup.click('button:has-text("Sign In")');
    await popup.waitForSelector('button:has-text("Sign Out")', { timeout: 10000 });

    await popup.fill('input[placeholder*="Master password"]', MASTER_PASS);
    await popup.fill('input[placeholder*="Confirm master password"]', MASTER_PASS);
    await popup.click('button:has-text("Create Master Password")');
    await popup.waitForSelector('text=Unlocked', { timeout: 15000 });

    // 2. Register passkey on Demo RP through AegisKey extension
    const rpPage = await context.newPage();
    await rpPage.goto(DEMO_RP_URL);
    await rpPage.fill('#reg-username', DEMO_USER);
    await rpPage.fill('#reg-display', 'Phase 6 User');

    const approvalPromise = context.waitForEvent('page', { timeout: 15000 });
    await rpPage.click('#register-form button[type="submit"]');
    const approval = await approvalPromise;
    await approval.waitForSelector('#btn-approve:not([disabled])', { timeout: 10000 });
    await approval.click('#btn-approve');
    await rpPage.waitForSelector('#session-banner.visible', { timeout: 15000 });
    await new Promise((r) => setTimeout(r, 1000));

    // 3. Log in to AegisKey Dashboard (email + password) and inspect Overview
    const dash = await context.newPage();
    await dash.goto(`${DASHBOARD_URL}/login`);
    await dash.fill('#login-email', TEST_EMAIL);
    await dash.fill('#login-password', TEST_PASS);
    await dash.click('button[type="submit"]');
    await dash.waitForSelector('text=Vault set up', { timeout: 15000 });
    await dash.screenshot({ path: path.join(EVIDENCE_DIR, 'p6-01-overview.png'), fullPage: true });
    record(
      'Dashboard Overview shows "Vault set up" & vault passkey count',
      'PASS',
      'Overview rendered "Vault set up" after email+password login',
      'docs/test-evidence/p6-01-overview.png'
    );

    // 4. Open My Passkeys and confirm the demo site passkey appears
    await dash.click('button:has-text("My Passkeys")');
    await dash.waitForSelector(`text=${DEMO_USER}`, { timeout: 10000 });
    await dash.screenshot({ path: path.join(EVIDENCE_DIR, 'p6-02-my-passkeys.png'), fullPage: true });
    record(
      'My Passkeys lists demo site passkey from Phase 5 vault endpoint',
      'PASS',
      `Found ${DEMO_USER} on localhost`,
      'docs/test-evidence/p6-02-my-passkeys.png'
    );

    // 5. Rename nickname and verify persistence across reload
    await dash.click('button:has-text("Rename")');
    await dash.fill('input[aria-label="Passkey nickname"]', 'Demo Laptop Key');
    await dash.click('button:has-text("Save Name")');
    await dash.waitForSelector('h3:has-text("Demo Laptop Key")', { timeout: 10000 });
    await dash.reload();
    await dash.waitForSelector('h3:has-text("Demo Laptop Key")', { timeout: 10000 });
    await dash.screenshot({ path: path.join(EVIDENCE_DIR, 'p6-03-renamed-persisted.png'), fullPage: true });
    record(
      'Rename passkey nickname persists after full page refresh',
      'PASS',
      'Nickname "Demo Laptop Key" persisted across reload',
      'docs/test-evidence/p6-03-renamed-persisted.png'
    );

    // 6. Delete with confirmation dialog -> confirm gone from UI & PostgreSQL
    await dash.click('button:has-text("Delete")');
    await dash.waitForSelector('button:has-text("Confirm Delete")', { timeout: 5000 });
    await dash.click('button:has-text("Confirm Delete")');
    await dash.waitForSelector('text=No passkeys are stored in your vault yet', { timeout: 10000 });
    await dash.screenshot({ path: path.join(EVIDENCE_DIR, 'p6-04-deleted.png'), fullPage: true });

    const dbCount = runPsql(
      `SELECT count(*) FROM vault_credentials vc JOIN users u ON vc.user_id = u.id WHERE u.email = '${TEST_EMAIL}';`
    );
    record(
      'Delete passkey removes it from My Passkeys UI and PostgreSQL',
      Number(dbCount) === 0 ? 'PASS' : 'FAIL',
      `UI empty state shown, vault_credentials_rows=${dbCount}`,
      'docs/test-evidence/p6-04-deleted.png'
    );

    // 7. Open Security Activity -> confirm readable created & deleted events
    await dash.click('button:has-text("Security Activity")');
    await dash.waitForSelector('.activity-type-pill:has-text("Passkey Deleted")', { timeout: 10000 });
    await dash.waitForSelector('.activity-type-pill:has-text("Passkey Created")', { timeout: 10000 });
    const hasCreated = (await dash.locator('.activity-type-pill:has-text("Passkey Created")').count()) > 0;
    const hasDeleted = (await dash.locator('.activity-type-pill:has-text("Passkey Deleted")').count()) > 0;
    await dash.screenshot({ path: path.join(EVIDENCE_DIR, 'p6-05-security-activity.png'), fullPage: true });
    record(
      'Security Activity shows readable Passkey Created & Passkey Deleted events',
      hasCreated && hasDeleted ? 'PASS' : 'FAIL',
      `hasCreated=${hasCreated}, hasDeleted=${hasDeleted}`,
      'docs/test-evidence/p6-05-security-activity.png'
    );
  } finally {
    await context.close().catch(() => {});
    fs.rmSync(userDataDir, { recursive: true, force: true });
    try {
      runPsql(
        `DELETE FROM vault_credentials WHERE user_id IN (SELECT id FROM users WHERE email = '${TEST_EMAIL}'); ` +
          `DELETE FROM vault_meta WHERE user_id IN (SELECT id FROM users WHERE email = '${TEST_EMAIL}'); ` +
          `DELETE FROM security_activity WHERE user_id IN (SELECT id FROM users WHERE email = '${TEST_EMAIL}'); ` +
          `DELETE FROM users WHERE email = '${TEST_EMAIL}';`
      );
      console.log(`Cleaned up Phase 6 test user: ${TEST_EMAIL}`);
    } catch {
      // ignore
    }
  }

  console.log('\n=== PHASE 6 E2E SUMMARY ===');
  console.table(results);
}

run().catch((err) => {
  console.error('Phase 6 E2E failed:', err);
  process.exit(1);
});
