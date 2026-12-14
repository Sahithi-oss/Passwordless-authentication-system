import { describe, it, expect } from 'vitest';
import {
  DEFAULT_KDF_ITERATIONS,
  evaluateMasterPasswordStrength,
  deriveVaultKey,
  exportSessionKeyJwk,
  importSessionKeyJwk,
  createVaultMeta,
  verifyAndDeriveVaultKey,
  encryptCredentialRecord,
  decryptCredentialRecord,
} from '../../../browser-extension/vault-crypto.js';

describe('AegisKey Phase 4 — Zero-Knowledge Encrypted Vault (PBKDF2 + AES-256-GCM)', () => {
  it('1. enforces 10-character minimum and scores password strength accurately', () => {
    expect(evaluateMasterPasswordStrength('short123')).toMatchObject({
      valid: false,
      score: 0,
      label: 'Too short',
    });
    expect(evaluateMasterPasswordStrength('abcdefghij').valid).toBe(true);
    expect(evaluateMasterPasswordStrength('Strong#Vault!2026').score).toBe(4);
  });

  it('2. derives 256-bit key with 600,000 PBKDF2-SHA256 iterations and detects wrong master password via keyCheck', async () => {
    const { vaultKey, meta } = await createVaultMeta('Correct#MasterPass2026');
    expect(vaultKey).toBeTruthy();
    expect(meta.kdfIterations).toBe(DEFAULT_KDF_ITERATIONS);
    expect(meta.kdfIterations).toBeGreaterThanOrEqual(600000);
    expect(meta.kdfSalt).toBeTruthy();
    expect(meta.keyCheckBlob).toBeTruthy();
    expect(meta.keyCheckIv).toBeTruthy();

    const verifiedKey = await verifyAndDeriveVaultKey('Correct#MasterPass2026', meta);
    expect(verifiedKey).not.toBeNull();

    const wrongKey = await verifyAndDeriveVaultKey('Wrong#MasterPass2026', meta);
    expect(wrongKey).toBeNull();
  }, 15000);

  it('3. encrypts private key and userHandle with AES-256-GCM using a fresh 12-byte IV every time and round-trips cleanly', async () => {
    const { vaultKey } = await createVaultMeta('Vault#RoundTrip2026');

    const plainRecord = {
      credentialId: 'cred-id-abc-123',
      rpId: 'localhost',
      origin: 'http://localhost:8081',
      userName: 'alice@demo.local',
      displayName: 'Alice Demo',
      userHandle: 'dXNlci1oYW5kbGUtMQ',
      privateKeyJwk: { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', d: 'secret-private-d' },
      signCount: 0,
      createdAt: '2026-11-25T10:00:00Z',
    };

    const enc1 = await encryptCredentialRecord(vaultKey, plainRecord);
    const enc2 = await encryptCredentialRecord(vaultKey, plainRecord);

    // Plaintext metadata stays readable when locked; private key & userHandle are NOT in plaintext
    expect(enc1.rpId).toBe('localhost');
    expect(enc1.displayName).toBe('Alice Demo');
    expect(enc1.privateKeyJwk).toBeUndefined();
    expect(enc1.userHandle).toBeUndefined();

    // Fresh random 12-byte IV on every encryption -> distinct IVs and ciphertexts
    expect(enc1.iv).not.toBe(enc2.iv);
    expect(enc1.encryptedBlob).not.toBe(enc2.encryptedBlob);

    // Decrypt round trip recovers exact private key & userHandle
    const decrypted = await decryptCredentialRecord(vaultKey, enc1);
    expect(decrypted.privateKeyJwk).toEqual(plainRecord.privateKeyJwk);
    expect(decrypted.userHandle).toBe('dXNlci1oYW5kbGUtMQ');

    // Tampered ciphertext fails AES-GCM authentication tag verification
    const tampered = { ...enc1, encryptedBlob: enc1.encryptedBlob.slice(0, -2) + 'AA' };
    await expect(decryptCredentialRecord(vaultKey, tampered)).rejects.toThrow();

    // Tampered 12-byte IV also fails AES-GCM decryption
    const badIv = { ...enc1, iv: enc2.iv };
    await expect(decryptCredentialRecord(vaultKey, badIv)).rejects.toThrow();
  }, 15000);

  it('4. isolates keys across distinct random salts even with identical master passwords', async () => {
    const sharedPassword = 'Identical#MasterPass2026';
    const vaultA = await createVaultMeta(sharedPassword);
    const vaultB = await createVaultMeta(sharedPassword);

    expect(vaultA.meta.kdfSalt).not.toBe(vaultB.meta.kdfSalt);

    const encA = await encryptCredentialRecord(vaultA.vaultKey, {
      credentialId: 'cred-salt-isolation',
      rpId: 'localhost',
      origin: 'http://localhost:8081',
      displayName: 'Salt Test',
      userHandle: 'handle-a',
      privateKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x1', y: 'y1', d: 'secret-a' },
      signCount: 0,
    });

    // Vault B's key (derived from a different salt) must fail to decrypt Vault A's record
    await expect(decryptCredentialRecord(vaultB.vaultKey, encA)).rejects.toThrow();
  }, 20000);

  it('5. enforces KDF security floors (>=600k iterations, >=16B salt, >=10 chars) and supports session key JWK reload', async () => {
    const validSalt = new Uint8Array(16).fill(0x42);

    await expect(deriveVaultKey('short', validSalt, DEFAULT_KDF_ITERATIONS)).rejects.toThrow();
    await expect(deriveVaultKey('Valid#Master2026', new Uint8Array(8), DEFAULT_KDF_ITERATIONS)).rejects.toThrow();
    await expect(deriveVaultKey('Valid#Master2026', validSalt, 100000)).rejects.toThrow();

    // Verify chrome.storage.session JWK export/import round-trip produces a usable non-extractable key
    const { vaultKey } = await createVaultMeta('Session#ReloadPass2026');
    const enc = await encryptCredentialRecord(vaultKey, {
      credentialId: 'cred-session-reload',
      rpId: 'localhost',
      origin: 'http://localhost:8081',
      displayName: 'Session Reload',
      userHandle: 'handle-session',
      privateKeyJwk: { kty: 'EC', crv: 'P-256', x: 'xs', y: 'ys', d: 'secret-session' },
      signCount: 2,
    });

    const jwk = await exportSessionKeyJwk(vaultKey);
    const reloadedKey = await importSessionKeyJwk(jwk);
    expect(reloadedKey.extractable).toBe(false);

    const decrypted = await decryptCredentialRecord(reloadedKey, enc);
    expect(decrypted.privateKeyJwk.d).toBe('secret-session');
    expect(decrypted.userHandle).toBe('handle-session');
  }, 15000);
});
