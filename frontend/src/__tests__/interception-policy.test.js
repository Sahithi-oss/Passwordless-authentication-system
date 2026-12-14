import { describe, it, expect } from 'vitest';
import { decideWebAuthnInterception } from '../../../browser-extension/interception-policy.js';

const SAMPLE_WEBSITES = [
  {
    id: 'w-ms',
    websiteName: 'Microsoft',
    websiteUrl: 'https://account.microsoft.com',
    allowedDomain: 'microsoft.com',
    email: 'user@outlook.com',
    credentialStatus: 'Not Registered',
  },
  {
    id: 'w-local',
    websiteName: 'Demo Relying Party',
    websiteUrl: 'http://localhost:8081',
    allowedDomain: 'localhost',
    email: 'demo@demo.local',
    credentialStatus: 'Registration Pending',
  },
];

// Non-secret metadata only (identical when vault is locked or unlocked; no privateKeyJwk)
const SAMPLE_LOCKED_CREDENTIALS = [
  {
    credentialId: 'cred-ms-1',
    rpId: 'microsoft.com',
    displayName: 'user@outlook.com',
    encryptedBlob: 'ciphertext-only',
    iv: '12-byte-iv-b64',
  },
  {
    credentialId: 'cred-local-1',
    rpId: 'localhost',
    displayName: 'demo@demo.local',
    encryptedBlob: 'ciphertext-only-2',
    iv: '12-byte-iv-b64-2',
  },
];

describe('AegisKey WebAuthn Interception Policy (Scoped Pass-Through)', () => {
  it('1. get(): intercepts when stored credential matches RP ID (empty allowCredentials), even while vault is locked', () => {
    const decision = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'login.microsoft.com',
      verifiedRpId: 'microsoft.com',
      allowCredentials: [],
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });

    expect(decision.intercept).toBe(true);
    expect(decision.action).toBe('INTERCEPT');
    expect(decision.matchingCredentials).toHaveLength(1);
    expect(decision.matchingCredentials[0].credentialId).toBe('cred-ms-1');
  });

  it('2. get(): silently passes through when no stored credential exists for RP ID (even if site is in Website Vault)', () => {
    const decision = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'login.microsoft.com',
      verifiedRpId: 'microsoft.com',
      allowCredentials: [],
      storedCredentials: [
        { credentialId: 'cred-local-1', rpId: 'localhost', displayName: 'demo@demo.local' },
      ],
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });

    expect(decision.intercept).toBe(false);
    expect(decision.action).toBe('FALLBACK_NATIVE');
    expect(decision.reason).toBe('no_matching_credential');
  });

  it('3. get(): enforces allowCredentials filtering', () => {
    const allowedMatch = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'localhost',
      verifiedRpId: 'localhost',
      allowCredentials: [{ id: 'cred-local-1' }],
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(allowedMatch.intercept).toBe(true);
    expect(allowedMatch.matchingCredentials.map((c) => c.credentialId)).toEqual(['cred-local-1']);

    const allowedMismatch = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'localhost',
      verifiedRpId: 'localhost',
      allowCredentials: [{ id: 'some-other-hardware-key-id' }],
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(allowedMismatch.intercept).toBe(false);
    expect(allowedMismatch.action).toBe('FALLBACK_NATIVE');
  });

  it('4. create(): intercepts matching domains and valid subdomains, passes through non-registered sites', () => {
    const subdomainMatch = decideWebAuthnInterception({
      operation: 'create',
      originHostname: 'login.microsoft.com',
      verifiedRpId: 'microsoft.com',
      storedCredentials: [],
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(subdomainMatch.intercept).toBe(true);
    expect(subdomainMatch.action).toBe('INTERCEPT');
    expect(subdomainMatch.matchedWebsites).toHaveLength(1);

    const unregistered = decideWebAuthnInterception({
      operation: 'create',
      originHostname: 'login.example.test',
      verifiedRpId: 'login.example.test',
      storedCredentials: [],
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(unregistered.intercept).toBe(false);
    expect(unregistered.action).toBe('FALLBACK_NATIVE');
    expect(unregistered.reason).toBe('site_not_in_website_vault');
  });

  it('5. create(): strictly rejects lookalike phishing domains (evil-microsoft.com, microsoft.com.attacker.com)', () => {
    const lookalike1 = decideWebAuthnInterception({
      operation: 'create',
      originHostname: 'evil-microsoft.com',
      verifiedRpId: 'evil-microsoft.com',
      storedCredentials: [],
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(lookalike1.intercept).toBe(false);
    expect(lookalike1.action).toBe('FALLBACK_NATIVE');

    const lookalike2 = decideWebAuthnInterception({
      operation: 'create',
      originHostname: 'microsoft.com.attacker.com',
      verifiedRpId: 'microsoft.com.attacker.com',
      storedCredentials: [],
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(lookalike2.intercept).toBe(false);
    expect(lookalike2.action).toBe('FALLBACK_NATIVE');
  });

  it('6. empty vault and unreachable/unloaded Website Vault list fall back to native pass-through', () => {
    const emptyGet = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'localhost',
      verifiedRpId: 'localhost',
      storedCredentials: [],
      websiteVaultEntries: [],
      websitesLoaded: true,
    });
    expect(emptyGet.intercept).toBe(false);
    expect(emptyGet.action).toBe('FALLBACK_NATIVE');

    const emptyCreate = decideWebAuthnInterception({
      operation: 'create',
      originHostname: 'localhost',
      verifiedRpId: 'localhost',
      storedCredentials: [],
      websiteVaultEntries: [],
      websitesLoaded: true,
    });
    expect(emptyCreate.intercept).toBe(false);
    expect(emptyCreate.action).toBe('FALLBACK_NATIVE');

    const unreachableCreate = decideWebAuthnInterception({
      operation: 'create',
      originHostname: 'login.microsoft.com',
      verifiedRpId: 'microsoft.com',
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: null,
      websitesLoaded: false,
    });
    expect(unreachableCreate.intercept).toBe(false);
    expect(unreachableCreate.action).toBe('FALLBACK_NATIVE');
    expect(unreachableCreate.reason).toBe('website_vault_unavailable');

    // get() still works from local non-secret credential metadata even when backend Website Vault is unreachable
    const offlineGet = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'login.microsoft.com',
      verifiedRpId: 'microsoft.com',
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: null,
      websitesLoaded: false,
    });
    expect(offlineGet.intercept).toBe(true);
    expect(offlineGet.action).toBe('INTERCEPT');
  });

  it('7. mediation: "conditional" never opens a popup on page load (userActivated=false), intercepts only on explicit user action', () => {
    const onPageLoad = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'localhost',
      verifiedRpId: 'localhost',
      mediation: 'conditional',
      userActivated: false,
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(onPageLoad.intercept).toBe(false);
    expect(onPageLoad.action).toBe('FALLBACK_NATIVE');
    expect(onPageLoad.reason).toBe('conditional_no_user_activation');

    const onUserAction = decideWebAuthnInterception({
      operation: 'get',
      originHostname: 'localhost',
      verifiedRpId: 'localhost',
      mediation: 'conditional',
      userActivated: true,
      storedCredentials: SAMPLE_LOCKED_CREDENTIALS,
      websiteVaultEntries: SAMPLE_WEBSITES,
      websitesLoaded: true,
    });
    expect(onUserAction.intercept).toBe(true);
    expect(onUserAction.action).toBe('INTERCEPT');
  });
});
