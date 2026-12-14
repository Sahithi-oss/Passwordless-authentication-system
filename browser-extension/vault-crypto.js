/**
 * AegisKey Phase 4 — Zero-Knowledge Encrypted Vault Cryptography (WebCrypto)
 *
 * Cryptographic Design:
 * 1. Key Derivation: PBKDF2-HMAC-SHA256 with >= 600,000 iterations and a random 16-byte salt
 *    derives a 256-bit AES-GCM vault key directly inside the extension.
 *    The master password and derived key NEVER leave the extension.
 * 2. Key Check: A fixed known string is encrypted with AES-256-GCM using a fresh 12-byte IV.
 *    Unlocking verifies the GCM authentication tag to detect wrong passwords without
 *    storing any password hash or leaking key material.
 * 3. Per-Credential Encryption: Each credential's sensitive secret (ES256 privateKeyJwk and
 *    userHandle) is encrypted with AES-256-GCM using a fresh random 12-byte IV on every write.
 *
 * Plaintext Metadata Trade-off:
 *   To allow the extension popup and dashboard to list passkeys and match Relying Party
 *   domains while the vault is locked (without prompting for the master password on every
 *   page load), non-secret metadata fields (rpId, displayName, credentialId, signCount,
 *   createdAt, lastUsedAt) are stored in plaintext alongside the encrypted secret blob.
 *   Private keys and user handles are NEVER stored in plaintext.
 *
 * Security Invariant:
 *   NEVER log master passwords, derived keys, private keys, signatures, or decrypted data.
 */

import { bytesToBase64Url, base64UrlToBytes } from './authenticator.js';

export const MIN_MASTER_PASSWORD_LENGTH = 10;
export const DEFAULT_KDF_ITERATIONS = 600000;
export const DEFAULT_AUTO_LOCK_MINUTES = 5;
const KEY_CHECK_PLAINTEXT = 'AEGISKEY_VAULT_KEY_CHECK_V1';

/**
 * Evaluates master password strength and enforces the 10-character minimum.
 */
export function evaluateMasterPasswordStrength(password) {
  const value = typeof password === 'string' ? password : '';
  if (value.length < MIN_MASTER_PASSWORD_LENGTH) {
    return {
      valid: false,
      score: 0,
      label: 'Too short',
      reason: `Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`,
    };
  }

  let score = 1;
  const hasLower = /[a-z]/.test(value);
  const hasUpper = /[A-Z]/.test(value);
  const hasDigit = /\d/.test(value);
  const hasSymbol = /[^A-Za-z0-9]/.test(value);
  const varietyCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;

  if (value.length >= 12) score += 1;
  if (varietyCount >= 3) score += 1;
  if (value.length >= 16 && varietyCount >= 3) score += 1;

  const labels = ['Too short', 'Weak', 'Fair', 'Good', 'Strong'];
  return {
    valid: true,
    score: Math.min(4, score),
    label: labels[Math.min(4, score)],
    reason: null,
  };
}

export function generateRandomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * Derives a 256-bit AES-GCM CryptoKey from masterPassword + 16-byte salt using PBKDF2-SHA256.
 */
export async function deriveVaultKey(
  masterPassword,
  saltBytes,
  iterations = DEFAULT_KDF_ITERATIONS
) {
  if (typeof masterPassword !== 'string' || masterPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
    throw new Error(`Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
  }
  if (!(saltBytes instanceof Uint8Array) || saltBytes.byteLength < 16) {
    throw new Error('A 16-byte random salt is required.');
  }
  if (!Number.isInteger(iterations) || iterations < DEFAULT_KDF_ITERATIONS) {
    throw new Error(`KDF iterations must be at least ${DEFAULT_KDF_ITERATIONS}.`);
  }

  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(masterPassword),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    true, // extractable ONLY for ephemeral chrome.storage.session persistence
    ['encrypt', 'decrypt']
  );
}

export async function exportSessionKeyJwk(vaultKey) {
  return crypto.subtle.exportKey('jwk', vaultKey);
}

export async function importSessionKeyJwk(jwk) {
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypts a UTF-8 JSON-serializable object with AES-256-GCM using a fresh random 12-byte IV.
 */
export async function encryptJsonWithVaultKey(vaultKey, dataObj) {
  const iv = generateRandomBytes(12);
  const plaintext = new TextEncoder().encode(JSON.stringify(dataObj));
  const ciphertextBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    vaultKey,
    plaintext
  );
  return {
    encryptedBlob: bytesToBase64Url(new Uint8Array(ciphertextBuf)),
    iv: bytesToBase64Url(iv),
  };
}

/**
 * Decrypts an AES-256-GCM payload produced by encryptJsonWithVaultKey.
 */
export async function decryptJsonWithVaultKey(vaultKey, encryptedBlobB64Url, ivB64Url) {
  const iv = base64UrlToBytes(ivB64Url);
  const ciphertext = base64UrlToBytes(encryptedBlobB64Url);
  const plaintextBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    vaultKey,
    ciphertext
  );
  return JSON.parse(new TextDecoder().decode(plaintextBuf));
}

/**
 * Creates vault metadata (random 16-byte salt, 600,000 iterations, and encrypted key-check value).
 */
export async function createVaultMeta(
  masterPassword,
  { iterations = DEFAULT_KDF_ITERATIONS, autoLockMinutes = DEFAULT_AUTO_LOCK_MINUTES } = {}
) {
  const strength = evaluateMasterPasswordStrength(masterPassword);
  if (!strength.valid) {
    throw new Error(strength.reason);
  }

  const salt = generateRandomBytes(16);
  const vaultKey = await deriveVaultKey(masterPassword, salt, iterations);
  const keyCheck = await encryptJsonWithVaultKey(vaultKey, { check: KEY_CHECK_PLAINTEXT });

  return {
    vaultKey,
    meta: {
      kdfSalt: bytesToBase64Url(salt),
      kdfIterations: iterations,
      keyCheckBlob: keyCheck.encryptedBlob,
      keyCheckIv: keyCheck.iv,
      autoLockMinutes,
      createdAt: new Date().toISOString(),
    },
  };
}

/**
 * Verifies a master password against stored vault metadata by decrypting the key-check value.
 * Returns the derived CryptoKey on success, or null if the password is incorrect.
 */
export async function verifyAndDeriveVaultKey(masterPassword, meta) {
  if (!meta || !meta.kdfSalt || !meta.keyCheckBlob || !meta.keyCheckIv) {
    return null;
  }
  if (typeof masterPassword !== 'string' || masterPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
    return null;
  }
  try {
    const salt = base64UrlToBytes(meta.kdfSalt);
    const iterations = Number(meta.kdfIterations) || DEFAULT_KDF_ITERATIONS;
    const vaultKey = await deriveVaultKey(masterPassword, salt, iterations);
    const decrypted = await decryptJsonWithVaultKey(
      vaultKey,
      meta.keyCheckBlob,
      meta.keyCheckIv
    );
    if (decrypted && decrypted.check === KEY_CHECK_PLAINTEXT) {
      return vaultKey;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Encrypts a credential record's sensitive fields (privateKeyJwk, userHandle) with a fresh 12-byte IV
 * while preserving non-secret metadata in plaintext for locked-state listing.
 */
export async function encryptCredentialRecord(vaultKey, plainRecord) {
  const { encryptedBlob, iv } = await encryptJsonWithVaultKey(vaultKey, {
    privateKeyJwk: plainRecord.privateKeyJwk,
    userHandle: plainRecord.userHandle || '',
  });

  return {
    credentialId: plainRecord.credentialId,
    rpId: plainRecord.rpId,
    origin: plainRecord.origin,
    displayName:
      plainRecord.displayName ||
      plainRecord.userName ||
      plainRecord.userDisplayName ||
      'Saved Passkey',
    userName: plainRecord.userName || plainRecord.displayName || '',
    publicKeySpki: plainRecord.publicKeySpki || null,
    signCount: Number(plainRecord.signCount) || 0,
    transports: Array.isArray(plainRecord.transports)
      ? plainRecord.transports
      : ['internal', 'hybrid'],
    websiteVaultId: plainRecord.websiteVaultId || null,
    createdAt: plainRecord.createdAt || new Date().toISOString(),
    lastUsedAt: plainRecord.lastUsedAt || null,
    encryptedBlob,
    iv,
  };
}

/**
 * Decrypts a stored encrypted credential record back into a full record usable for signing.
 */
export async function decryptCredentialRecord(vaultKey, encryptedRecord) {
  const secret = await decryptJsonWithVaultKey(
    vaultKey,
    encryptedRecord.encryptedBlob,
    encryptedRecord.iv
  );
  return {
    ...encryptedRecord,
    privateKeyJwk: secret.privateKeyJwk,
    userHandle: secret.userHandle || '',
  };
}
