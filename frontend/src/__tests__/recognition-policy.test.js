import { describe, it, expect } from 'vitest';
import {
  RECOGNITION_COOLDOWN_MS,
  decideRecognitionDialog,
} from '../../../browser-extension/recognition-policy.js';

const WEBSITES = [
  {
    id: 'w-local',
    websiteName: 'Demo Relying Party',
    websiteUrl: 'http://localhost:8081',
    allowedDomain: 'localhost',
    email: 'demo@demo.local',
    credentialStatus: 'Authentication Available',
  },
  {
    id: 'w-ms',
    websiteName: 'Microsoft',
    websiteUrl: 'https://account.microsoft.com',
    allowedDomain: 'microsoft.com',
    email: 'user@outlook.com',
    credentialStatus: 'Not Registered',
  },
];

const CREDS = [
  { credentialId: 'cred-local-1', rpId: 'localhost', displayName: 'demo@demo.local' },
];

describe('AegisKey Automatic Recognition Dialog Trigger Policy', () => {
  it('1. shows dialog when site is registered in Website Vault AND has a stored credential', () => {
    const res = decideRecognitionDialog({
      tabUrl: 'http://localhost:8081/',
      status: 'complete',
      isTopLevel: true,
      isActiveTab: true,
      isWindowFocused: true,
      globalEnabled: true,
      hasOpenDialog: false,
      nowMs: 1_000_000,
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS,
    });
    expect(res.show).toBe(true);
    expect(res.domainKey).toBe('localhost');
    expect(res.primaryWebsite.websiteName).toBe('Demo Relying Party');
  });

  it('2. does NOT show for unregistered sites or lookalike phishing domains', () => {
    const unregistered = decideRecognitionDialog({
      tabUrl: 'https://login.example.test/',
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS,
    });
    expect(unregistered.show).toBe(false);
    expect(unregistered.reason).toBe('not_in_website_vault');

    const lookalike = decideRecognitionDialog({
      tabUrl: 'https://evil-microsoft.com/',
      websiteVaultEntries: WEBSITES,
      storedCredentials: [{ credentialId: 'c-ms', rpId: 'microsoft.com' }],
    });
    expect(lookalike.show).toBe(false);
    expect(lookalike.reason).toBe('not_in_website_vault');
  });

  it('3. does NOT show for a Website Vault site that has NO stored credential', () => {
    const res = decideRecognitionDialog({
      tabUrl: 'https://login.microsoft.com/',
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS, // only localhost cred, none for microsoft.com
    });
    expect(res.show).toBe(false);
    expect(res.reason).toBe('no_stored_credential');
  });

  it('4. enforces 10-minute per-domain cooldown and re-allows after cooldown expires', () => {
    const now = 2_000_000;
    const withinCooldown = decideRecognitionDialog({
      tabUrl: 'http://localhost:8081/',
      nowMs: now,
      cooldownByDomain: { localhost: now - (RECOGNITION_COOLDOWN_MS - 1000) },
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS,
    });
    expect(withinCooldown.show).toBe(false);
    expect(withinCooldown.reason).toBe('cooldown_active');

    const afterCooldown = decideRecognitionDialog({
      tabUrl: 'http://localhost:8081/',
      nowMs: now,
      cooldownByDomain: { localhost: now - RECOGNITION_COOLDOWN_MS - 1 },
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS,
    });
    expect(afterCooldown.show).toBe(true);
  });

  it('5. respects per-site "Don\'t show again" and global toggle off', () => {
    const suppressed = decideRecognitionDialog({
      tabUrl: 'http://localhost:8081/',
      suppressedDomains: { localhost: true },
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS,
    });
    expect(suppressed.show).toBe(false);
    expect(suppressed.reason).toBe('suppressed_for_site');

    const toggleOff = decideRecognitionDialog({
      tabUrl: 'http://localhost:8081/',
      globalEnabled: false,
      websiteVaultEntries: WEBSITES,
      storedCredentials: CREDS,
    });
    expect(toggleOff.show).toBe(false);
    expect(toggleOff.reason).toBe('global_toggle_off');
  });

  it('6. rejects non-top-level frame, non-http pages, background tab, unfocused window, and already-open dialog', () => {
    expect(
      decideRecognitionDialog({
        tabUrl: 'http://localhost:8081/',
        isTopLevel: false,
        websiteVaultEntries: WEBSITES,
        storedCredentials: CREDS,
      })
    ).toMatchObject({ show: false, reason: 'not_top_level_frame' });

    expect(
      decideRecognitionDialog({
        tabUrl: 'chrome://extensions',
        websiteVaultEntries: WEBSITES,
        storedCredentials: CREDS,
      })
    ).toMatchObject({ show: false, reason: 'non_http_protocol' });

    expect(
      decideRecognitionDialog({
        tabUrl: 'file:///C:/test.html',
        websiteVaultEntries: WEBSITES,
        storedCredentials: CREDS,
      })
    ).toMatchObject({ show: false, reason: 'non_http_protocol' });

    expect(
      decideRecognitionDialog({
        tabUrl: 'http://localhost:8081/',
        isActiveTab: false,
        websiteVaultEntries: WEBSITES,
        storedCredentials: CREDS,
      })
    ).toMatchObject({ show: false, reason: 'background_tab' });

    expect(
      decideRecognitionDialog({
        tabUrl: 'http://localhost:8081/',
        isWindowFocused: false,
        websiteVaultEntries: WEBSITES,
        storedCredentials: CREDS,
      })
    ).toMatchObject({ show: false, reason: 'window_not_focused' });

    expect(
      decideRecognitionDialog({
        tabUrl: 'http://localhost:8081/',
        hasOpenDialog: true,
        websiteVaultEntries: WEBSITES,
        storedCredentials: CREDS,
      })
    ).toMatchObject({ show: false, reason: 'dialog_already_open' });
  });
});
