/**
 * Website Vault URL -> Domain derivation and hostname validation utilities.
 *
 * - Derives the domain strictly from a valid http(s) URL's hostname,
 *   lowercased and stripping a leading "www.".
 * - Keeps the user's Website Name untouched.
 * - Validates that any manually entered or derived domain looks like a
 *   valid hostname (e.g., "webauthn.io", "example.com", "localhost") and
 *   rejects bare non-hostname words such as "website".
 */

const HOSTNAME_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function isValidDomainHostname(rawDomain) {
  if (!rawDomain || typeof rawDomain !== 'string') {
    return false;
  }
  let cleaned = rawDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (cleaned.startsWith('www.') && cleaned.length > 4) {
    cleaned = cleaned.slice(4);
  }
  if (!cleaned || cleaned.length > 253 || cleaned.includes('..')) {
    return false;
  }
  if (cleaned === 'localhost') {
    return true;
  }
  const labels = cleaned.split('.');
  if (labels.length < 2) {
    return false;
  }
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld)) {
    return false;
  }
  return labels.every((label) => HOSTNAME_LABEL_RE.test(label));
}

export function deriveDomainFromUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return '';
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return '';
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return '';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return '';
  }
  let host = (parsed.hostname || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (host.startsWith('www.') && host.length > 4) {
    host = host.slice(4);
  }
  return isValidDomainHostname(host) ? host : '';
}
