import { describe, it, expect } from 'vitest';
import { deriveDomainFromUrl, isValidDomainHostname } from '../utils/domainUtils';

describe('Website Vault Domain Derivation & Hostname Validation', () => {
  it('1. derives clean hostnames from valid URLs (stripping leading www., paths, and ports)', () => {
    expect(deriveDomainFromUrl('https://webauthn.io')).toBe('webauthn.io');
    expect(deriveDomainFromUrl('https://www.example.com/login')).toBe('example.com');
    expect(deriveDomainFromUrl('http://localhost:8081')).toBe('localhost');
    expect(deriveDomainFromUrl('https://WWW.GitHub.COM/settings/passkeys')).toBe('github.com');
  });

  it('2. rejects invalid URLs and non-hostname strings', () => {
    expect(deriveDomainFromUrl('website')).toBe('');
    expect(deriveDomainFromUrl('https://website')).toBe('');
    expect(deriveDomainFromUrl('not a url')).toBe('');
    expect(deriveDomainFromUrl('ftp://example.com')).toBe('');
    expect(deriveDomainFromUrl('')).toBe('');
    expect(deriveDomainFromUrl(null)).toBe('');
  });

  it('3. validates hostnames strictly (accepts real domains & localhost, rejects bare words)', () => {
    expect(isValidDomainHostname('webauthn.io')).toBe(true);
    expect(isValidDomainHostname('www.example.com')).toBe(true);
    expect(isValidDomainHostname('localhost')).toBe(true);
    expect(isValidDomainHostname('accounts.google.com')).toBe(true);

    expect(isValidDomainHostname('website')).toBe(false);
    expect(isValidDomainHostname('bad host')).toBe(false);
    expect(isValidDomainHostname('foo..bar.com')).toBe(false);
    expect(isValidDomainHostname('-bad.com')).toBe(false);
    expect(isValidDomainHostname('')).toBe(false);
  });
});
