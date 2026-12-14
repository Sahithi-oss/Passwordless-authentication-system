/**
 * AegisKey WebAuthn Interception Policy (Pure Decision Engine)
 *
 * Runs in the background service worker BEFORE opening any approval popup.
 * Uses ONLY non-secret metadata (rpId, originHostname, credentialId, Website Vault domains)
 * so it works identically whether the encrypted vault is locked or unlocked.
 *
 * Rules:
 * 1. get(): intercept ONLY if AegisKey has at least one stored credential for verifiedRpId
 *    that satisfies allowCredentials (any match if allowCredentials is empty). Otherwise
 *    return FALLBACK_NATIVE silently.
 * 2. create(): intercept ONLY if originHostname matches a Website Vault entry from the
 *    dashboard using the strict phishing-resistant matcher (subdomains allowed, lookalikes
 *    rejected). If the Website Vault list is not loaded / unreachable, return FALLBACK_NATIVE.
 * 3. mediation: "conditional": never open a popup on page load. If no matching credential,
 *    return FALLBACK_NATIVE; if there is a match, intercept only when userActivated is true.
 */

import { normalizeHostname, findMatchingWebsites } from './matcher.js';

/**
 * Decides whether AegisKey should intercept a WebAuthn ceremony or silently pass it
 * through to the browser's original native navigator.credentials implementation.
 *
 * @param {object} params
 * @param {'create'|'get'} params.operation
 * @param {string} params.originHostname - Hostname extracted from browser-verified sender.tab.url
 * @param {string} params.verifiedRpId - RP ID already validated against sender.tab.url
 * @param {Array<{id?: string}>} [params.allowCredentials] - PublicKeyCredentialRequestOptions.allowCredentials
 * @param {string} [params.mediation] - CredentialRequestOptions.mediation ('optional'|'conditional'|...)
 * @param {boolean} [params.userActivated] - Whether the call occurred during explicit user activation
 * @param {Array<{rpId: string, credentialId: string}>} [params.storedCredentials] - Non-secret credential metadata
 * @param {Array<object>|null} [params.websiteVaultEntries] - Cached/synced Website Vault entries
 * @param {boolean} [params.websitesLoaded] - False when Website Vault list is unavailable/not loaded
 * @returns {{
 *   intercept: boolean,
 *   action: 'INTERCEPT' | 'FALLBACK_NATIVE',
 *   reason: string,
 *   matchingCredentials: Array<object>,
 *   matchedWebsites: Array<object>
 * }}
 */
export function decideWebAuthnInterception({
  operation,
  originHostname,
  verifiedRpId,
  allowCredentials = [],
  mediation = 'optional',
  userActivated = true,
  storedCredentials = [],
  websiteVaultEntries = [],
  websitesLoaded = true,
}) {
  const op = operation === 'create' ? 'create' : 'get';
  const normalizedHost = normalizeHostname(originHostname);
  const normalizedRpId = normalizeHostname(verifiedRpId);
  const creds = Array.isArray(storedCredentials) ? storedCredentials : [];
  const websites = Array.isArray(websiteVaultEntries) ? websiteVaultEntries : [];

  if (!normalizedHost || !normalizedRpId) {
    return {
      intercept: false,
      action: 'FALLBACK_NATIVE',
      reason: 'invalid_host_or_rpid',
      matchingCredentials: [],
      matchedWebsites: [],
    };
  }

  if (op === 'get') {
    const rpCreds = creds.filter((c) => c && normalizeHostname(c.rpId) === normalizedRpId);
    const allowList = Array.isArray(allowCredentials) ? allowCredentials : [];
    const allowIds = new Set(allowList.map((c) => c && c.id).filter(Boolean));

    const matchingCredentials =
      allowIds.size > 0
        ? rpCreds.filter((c) => allowIds.has(c.credentialId))
        : rpCreds;

    if (matchingCredentials.length === 0) {
      return {
        intercept: false,
        action: 'FALLBACK_NATIVE',
        reason: 'no_matching_credential',
        matchingCredentials: [],
        matchedWebsites: [],
      };
    }

    // Rule 5: Never open a popup on page load for mediation: "conditional"
    if (mediation === 'conditional' && !userActivated) {
      return {
        intercept: false,
        action: 'FALLBACK_NATIVE',
        reason: 'conditional_no_user_activation',
        matchingCredentials,
        matchedWebsites: [],
      };
    }

    const matchedWebsites = websitesLoaded
      ? findMatchingWebsites(normalizedHost, websites)
      : [];

    return {
      intercept: true,
      action: 'INTERCEPT',
      reason: 'matching_credential_found',
      matchingCredentials,
      matchedWebsites,
    };
  }

  // op === 'create'
  // Rule 7: If Website Vault list is not loaded / unreachable, fall back to native
  if (!websitesLoaded || !Array.isArray(websiteVaultEntries)) {
    return {
      intercept: false,
      action: 'FALLBACK_NATIVE',
      reason: 'website_vault_unavailable',
      matchingCredentials: [],
      matchedWebsites: [],
    };
  }

  // Rule 2 & 3: Strict domain matching against Website Vault entries
  const matchedWebsites = findMatchingWebsites(normalizedHost, websites);
  if (matchedWebsites.length === 0) {
    return {
      intercept: false,
      action: 'FALLBACK_NATIVE',
      reason: 'site_not_in_website_vault',
      matchingCredentials: [],
      matchedWebsites: [],
    };
  }

  return {
    intercept: true,
    action: 'INTERCEPT',
    reason: 'matched_website_vault_entry',
    matchingCredentials: [],
    matchedWebsites,
  };
}
