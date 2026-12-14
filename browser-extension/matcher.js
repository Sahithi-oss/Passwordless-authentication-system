/**
 * AegisKey Phishing-Resistant Website & Domain Matcher
 *
 * Security Requirements:
 * 1. Normalizes hostnames safely (lowercasing, stripping ports/paths/leading www).
 * 2. Matches ONLY exact domains or valid dot-delimited subdomains.
 * 3. Prevents partial-string or lookalike phishing domain matches:
 *    - "accounts.google.com" matches allowedDomain "google.com" or "accounts.google.com"
 *    - "evil-google.com" NEVER matches "google.com"
 *    - "google.com.phishing.net" NEVER matches "google.com"
 */

const OFFICIAL_SETTINGS_BY_DOMAIN = [
  {
    domains: ['google.com', 'accounts.google.com', 'mail.google.com', 'gmail.com'],
    settingsUrl: 'https://myaccount.google.com/signinoptions/passkeys',
    registrableDomain: 'google.com',
  },
  {
    domains: ['github.com'],
    settingsUrl: 'https://github.com/settings/passkeys',
    registrableDomain: 'github.com',
  },
  {
    domains: ['microsoft.com', 'account.microsoft.com', 'live.com', 'account.live.com', 'outlook.com', 'microsoftonline.com'],
    settingsUrl: 'https://account.live.com/proofs/manage',
    registrableDomain: 'microsoft.com',
  },
  {
    domains: ['instagram.com', 'accountscenter.instagram.com'],
    settingsUrl: 'https://accountscenter.instagram.com/password_and_security/passkeys',
    registrableDomain: 'instagram.com',
  },
  {
    domains: ['facebook.com', 'accountscenter.facebook.com'],
    settingsUrl: 'https://accountscenter.facebook.com/password_and_security/passkeys',
    registrableDomain: 'facebook.com',
  },
  {
    domains: ['apple.com', 'appleid.apple.com', 'icloud.com'],
    settingsUrl: 'https://appleid.apple.com/account/manage',
    registrableDomain: 'apple.com',
  },
  {
    domains: ['linkedin.com'],
    settingsUrl: 'https://www.linkedin.com/mypreferences/d/sign-in-and-security',
    registrableDomain: 'linkedin.com',
  },
  {
    domains: ['amazon.com', 'aws.amazon.com'],
    settingsUrl: 'https://www.amazon.com/a/settings/approval',
    registrableDomain: 'amazon.com',
  },
  {
    domains: ['paypal.com'],
    settingsUrl: 'https://www.paypal.com/myaccount/security',
    registrableDomain: 'paypal.com',
  },
];

export function normalizeHostname(input) {
  if (!input || typeof input !== 'string') {
    return '';
  }
  let raw = input.trim().toLowerCase();
  if (!raw) return '';

  if (raw.startsWith('http://') || raw.startsWith('https://')) {
    try {
      const parsed = new URL(raw);
      raw = parsed.hostname.toLowerCase();
    } catch {
      return '';
    }
  } else {
    const slashIdx = raw.indexOf('/');
    if (slashIdx >= 0) raw = raw.slice(0, slashIdx);
    const colonIdx = raw.indexOf(':');
    if (colonIdx >= 0) raw = raw.slice(0, colonIdx);
  }

  raw = raw.replace(/^\.+|\.+$/g, '');
  if (raw.startsWith('www.') && raw.length > 4) {
    raw = raw.slice(4);
  }

  // Reject invalid characters
  if (!/^[a-z0-9.-]+$/.test(raw) || raw.includes('..')) {
    return '';
  }
  return raw;
}

export function isDomainOrSubdomain(visitedHostname, targetDomain) {
  const visited = normalizeHostname(visitedHostname);
  const target = normalizeHostname(targetDomain);
  if (!visited || !target) {
    return false;
  }
  if (visited === target) {
    return true;
  }
  return visited.endsWith(`.${target}`);
}

export function resolveRegistrableDomain(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return '';

  for (const provider of OFFICIAL_SETTINGS_BY_DOMAIN) {
    for (const d of provider.domains) {
      if (host === d || host.endsWith(`.${d}`)) {
        return provider.registrableDomain;
      }
    }
  }
  return host;
}

export function resolveOfficialPasskeyUrl(websiteName, websiteUrl, allowedDomain) {
  const host =
    normalizeHostname(allowedDomain) ||
    normalizeHostname(websiteUrl);

  for (const provider of OFFICIAL_SETTINGS_BY_DOMAIN) {
    for (const d of provider.domains) {
      if (host === d || host.endsWith(`.${d}`)) {
        return provider.settingsUrl;
      }
    }
  }

  const lowerName = (websiteName || '').toLowerCase();
  if (lowerName === 'google' || lowerName === 'gmail') {
    return 'https://myaccount.google.com/signinoptions/passkeys';
  }
  if (lowerName === 'github') {
    return 'https://github.com/settings/passkeys';
  }
  if (lowerName === 'microsoft') {
    return 'https://account.live.com/proofs/manage';
  }
  return null;
}

/**
 * Determines whether a visited tab hostname securely matches a Website Vault entry.
 */
export function isHostnameMatch(visitedHostname, entry) {
  const visited = normalizeHostname(visitedHostname);
  if (!visited || !entry) {
    return false;
  }

  const allowedDomain = normalizeHostname(entry.allowedDomain);
  const urlDomain = normalizeHostname(entry.websiteUrl);

  if (allowedDomain && isDomainOrSubdomain(visited, allowedDomain)) {
    return true;
  }
  if (urlDomain && isDomainOrSubdomain(visited, urlDomain)) {
    return true;
  }

  // Allow official multi-subdomain ecosystems (e.g., accounts.google.com <-> mail.google.com)
  // while strictly rejecting lookalike domains (e.g., evil-google.com).
  const targetBasis = allowedDomain || urlDomain;
  if (targetBasis.endsWith('.google.com') || targetBasis === 'google.com') {
    return isDomainOrSubdomain(visited, 'google.com');
  }
  if (
    targetBasis.endsWith('.microsoft.com') ||
    targetBasis === 'microsoft.com' ||
    targetBasis.endsWith('.live.com') ||
    targetBasis === 'live.com'
  ) {
    return (
      isDomainOrSubdomain(visited, 'microsoft.com') ||
      isDomainOrSubdomain(visited, 'live.com') ||
      isDomainOrSubdomain(visited, 'microsoftonline.com')
    );
  }
  if (targetBasis.endsWith('.github.com') || targetBasis === 'github.com') {
    return isDomainOrSubdomain(visited, 'github.com');
  }
  if (targetBasis.endsWith('.instagram.com') || targetBasis === 'instagram.com') {
    return isDomainOrSubdomain(visited, 'instagram.com');
  }
  if (targetBasis.endsWith('.facebook.com') || targetBasis === 'facebook.com') {
    return isDomainOrSubdomain(visited, 'facebook.com');
  }

  return false;
}

export function findMatchingWebsites(visitedHostname, websites = []) {
  const visited = normalizeHostname(visitedHostname);
  if (!visited || !Array.isArray(websites)) {
    return [];
  }
  return websites
    .filter((entry) => isHostnameMatch(visited, entry))
    .map((entry) => ({
      id: entry.id,
      websiteName: entry.websiteName,
      websiteUrl: entry.websiteUrl,
      allowedDomain:
        normalizeHostname(entry.allowedDomain) || normalizeHostname(entry.websiteUrl),
      email: entry.email,
      category: entry.category,
      passkeyStatus: entry.passkeyStatus,
      credentialStatus: entry.credentialStatus || 'Not Registered',
      credentialIdRef: entry.credentialIdRef || null,
      rpId: entry.rpId || null,
      lastUsedAt: entry.lastUsedAt || null,
      providerSupportsPasskeys: Boolean(entry.providerSupportsPasskeys),
      securitySettingsUrl:
        entry.securitySettingsUrl ||
        resolveOfficialPasskeyUrl(entry.websiteName, entry.websiteUrl, entry.allowedDomain),
      updatedAt: entry.updatedAt,
    }));
}

export function isValidExternalUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}
