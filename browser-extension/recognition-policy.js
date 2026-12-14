/**
 * AegisKey Automatic Website Recognition Dialog Policy (Pure Decision Engine)
 *
 * Evaluates whether to automatically open the non-signing recognition popup
 * when Chrome reports a top-level tab navigation complete (chrome.tabs.onUpdated).
 *
 * Security & Noise-Control Guarantees:
 * - Uses ONLY browser-verified tab URLs (never page-supplied messages).
 * - Only triggers for http(s) pages in the active tab of a focused window.
 * - Requires BOTH a strict Website Vault domain match AND at least one stored
 *   AegisKey credential for that site's RP ID.
 * - Enforces a 10-minute per-domain cooldown, per-site "Don't show again",
 *   global toggle, and single-window guard.
 */

import {
  normalizeHostname,
  isDomainOrSubdomain,
  findMatchingWebsites,
} from './matcher.js';

export const RECOGNITION_COOLDOWN_MS = 10 * 60 * 1000; // 10 minutes

const DEFAULT_DASHBOARD_ORIGINS = new Set([
  'http://localhost:5173',
  'http://127.0.0.1:5173',
]);

/**
 * Decides whether AegisKey should automatically open the recognition dialog for a tab visit.
 */
export function decideRecognitionDialog({
  tabUrl,
  status = 'complete',
  isTopLevel = true,
  isActiveTab = true,
  isWindowFocused = true,
  globalEnabled = true,
  hasOpenDialog = false,
  nowMs = Date.now(),
  cooldownByDomain = {},
  suppressedDomains = {},
  websiteVaultEntries = [],
  storedCredentials = [],
  dashboardOrigins = DEFAULT_DASHBOARD_ORIGINS,
}) {
  if (status !== 'complete') {
    return { show: false, reason: 'status_not_complete' };
  }
  if (!isTopLevel) {
    return { show: false, reason: 'not_top_level_frame' };
  }
  if (!isActiveTab) {
    return { show: false, reason: 'background_tab' };
  }
  if (!isWindowFocused) {
    return { show: false, reason: 'window_not_focused' };
  }
  if (!globalEnabled) {
    return { show: false, reason: 'global_toggle_off' };
  }
  if (hasOpenDialog) {
    return { show: false, reason: 'dialog_already_open' };
  }
  if (!tabUrl || typeof tabUrl !== 'string') {
    return { show: false, reason: 'missing_url' };
  }

  let parsed;
  try {
    parsed = new URL(tabUrl);
  } catch {
    return { show: false, reason: 'invalid_url' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { show: false, reason: 'non_http_protocol' };
  }
  if (dashboardOrigins && dashboardOrigins.has(parsed.origin)) {
    return { show: false, reason: 'dashboard_origin' };
  }

  const hostname = normalizeHostname(parsed.hostname);
  if (!hostname) {
    return { show: false, reason: 'empty_hostname' };
  }

  // Must match a Website Vault entry via the strict matcher
  const matchedWebsites = findMatchingWebsites(hostname, websiteVaultEntries);
  if (matchedWebsites.length === 0) {
    return { show: false, reason: 'not_in_website_vault' };
  }

  // Must ALSO have at least one stored credential for that site's RP ID
  const creds = Array.isArray(storedCredentials) ? storedCredentials : [];
  const matchingCredentials = creds.filter((c) => {
    if (!c || !c.rpId) return false;
    const rpId = normalizeHostname(c.rpId);
    if (!rpId) return false;
    // For localhost / 127.0.0.1, require exact match
    if (hostname === 'localhost' || hostname === '127.0.0.1') {
      return rpId === hostname;
    }
    return isDomainOrSubdomain(hostname, rpId);
  });

  if (matchingCredentials.length === 0) {
    return { show: false, reason: 'no_stored_credential' };
  }

  const primaryWebsite = matchedWebsites[0];
  const domainKey = normalizeHostname(primaryWebsite.allowedDomain) || hostname;

  // Check per-site "Don't show again" suppression
  const suppressedSet = Array.isArray(suppressedDomains)
    ? new Set(suppressedDomains.map((d) => normalizeHostname(d)).filter(Boolean))
    : new Set(
        Object.entries(suppressedDomains || {})
          .filter(([, v]) => Boolean(v))
          .map(([k]) => normalizeHostname(k))
          .filter(Boolean)
      );

  if (suppressedSet.has(domainKey) || suppressedSet.has(hostname)) {
    return { show: false, reason: 'suppressed_for_site', domainKey };
  }

  // Check 10-minute per-domain cooldown
  const lastShown = Number((cooldownByDomain && cooldownByDomain[domainKey]) || 0);
  if (lastShown > 0 && nowMs - lastShown < RECOGNITION_COOLDOWN_MS) {
    return { show: false, reason: 'cooldown_active', domainKey };
  }

  return {
    show: true,
    reason: 'matched_registered_site',
    domainKey,
    origin: parsed.origin,
    hostname,
    primaryWebsite,
    matchingCredentials,
  };
}
