/**
 * AegisKey Phase 3 — WebAuthn / FIDO2 Authenticator Cryptographic Engine (WebCrypto)
 *
 * Implements W3C WebAuthn Level 2/3 cryptographic primitives using the browser's
 * native WebCrypto API (ES256 / ECDSA P-256 with SHA-256):
 * - Deterministic CBOR encoding for COSE_Key (RFC 8152) and AttestationObject ("none")
 * - authenticatorData byte layout (SHA-256(rpId) || flags || signCount || attestedCredentialData)
 * - IEEE P1363 raw (r || s) -> ASN.1 DER ECDSA signature conversion
 * - clientDataJSON construction bound strictly to browser-verified origin
 * - Strict RP ID validation against browser-verified origin (rejecting lookalikes & TLDs)
 *
 * Security Note:
 * - Never logs private keys, signatures, or sensitive material.
 */

import { normalizeHostname, isDomainOrSubdomain } from './matcher.js';

// Common public suffixes / bare TLDs that must NEVER be accepted as an RP ID
const BLOCKED_PUBLIC_SUFFIXES = new Set([
  'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'io', 'co', 'ai', 'app', 'dev',
  'uk', 'co.uk', 'org.uk', 'ac.uk', 'in', 'co.in', 'ac.in', 'de', 'fr', 'jp', 'au',
  'com.au', 'ca', 'us', 'eu', 'info', 'biz', 'me', 'tv', 'xyz', 'local', 'test',
]);

// WebAuthn Authenticator Data Flags (W3C WebAuthn Section 6.1)
export const FLAG_UP = 0x01; // User Present (bit 0)
export const FLAG_UV = 0x04; // User Verified (bit 2)
export const FLAG_BE = 0x08; // Backup Eligible (bit 3) — synced passkey
export const FLAG_BS = 0x10; // Backup State (bit 4) — currently backed up
export const FLAG_AT = 0x40; // Attested Credential Data included (bit 6)

export const REGISTRATION_FLAGS = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT; // 0x5d
export const AUTHENTICATION_FLAGS = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS;         // 0x1d

export function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < arr.byteLength; i += 1) {
    binary += String.fromCharCode(arr[i]);
  }
  const b64 = typeof btoa === 'function'
    ? btoa(binary)
    : Buffer.from(arr).toString('base64');
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(b64url) {
  if (!b64url || typeof b64url !== 'string') {
    return new Uint8Array(0);
  }
  const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  if (typeof atob === 'function') {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr instanceof Uint8Array ? arr : new Uint8Array(arr), offset);
    offset += arr.byteLength;
  }
  return out;
}

/**
 * Validates that a requested RP ID is legally permitted for a browser-verified origin.
 * - Origin must be https:// or http://localhost (or http://127.0.0.1).
 * - RP ID must equal the origin's hostname or be a valid registrable-domain suffix.
 * - Rejects lookalike domains (e.g., evil-google.com vs google.com) and bare TLDs (e.g., "com").
 */
export function validateRpIdForOrigin(originUrl, requestedRpId) {
  let parsed;
  try {
    parsed = new URL(originUrl);
  } catch {
    return { valid: false, rpId: null, origin: null, reason: 'Invalid origin URL' };
  }

  const isLocalhost = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  const isSecure = parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLocalhost);
  if (!isSecure) {
    return { valid: false, rpId: null, origin: null, reason: 'Insecure origin' };
  }

  const originHost = normalizeHostname(parsed.hostname);
  if (!originHost) {
    return { valid: false, rpId: null, origin: null, reason: 'Empty origin hostname' };
  }

  if (!requestedRpId) {
    return { valid: true, rpId: originHost, origin: parsed.origin };
  }

  const candidate = normalizeHostname(requestedRpId);
  if (!candidate) {
    return { valid: false, rpId: null, origin: parsed.origin, reason: 'Invalid RP ID syntax' };
  }

  if (isLocalhost) {
    if (candidate === originHost) {
      return { valid: true, rpId: candidate, origin: parsed.origin };
    }
    return { valid: false, rpId: null, origin: parsed.origin, reason: 'RP ID mismatch for localhost' };
  }

  // Reject bare TLDs / public suffixes
  if (BLOCKED_PUBLIC_SUFFIXES.has(candidate) || !candidate.includes('.')) {
    return { valid: false, rpId: null, origin: parsed.origin, reason: 'RP ID cannot be a public suffix' };
  }

  if (!isDomainOrSubdomain(originHost, candidate)) {
    return { valid: false, rpId: null, origin: parsed.origin, reason: 'RP ID is not a valid suffix of origin host' };
  }

  return { valid: true, rpId: candidate, origin: parsed.origin };
}

// =============================================================================
// Minimal Deterministic CBOR Encoder (RFC 8949 / CTAP2 Canonical Encoding)
// =============================================================================

function encodeCborHead(majorType, value) {
  const mt = majorType << 5;
  if (value < 24) {
    return new Uint8Array([mt | value]);
  }
  if (value < 0x100) {
    return new Uint8Array([mt | 24, value]);
  }
  if (value < 0x10000) {
    return new Uint8Array([mt | 25, (value >> 8) & 0xff, value & 0xff]);
  }
  const buf = new Uint8Array(5);
  buf[0] = mt | 26;
  new DataView(buf.buffer).setUint32(1, value, false);
  return buf;
}

export function cborEncode(value) {
  if (typeof value === 'number' && Number.isInteger(value)) {
    if (value >= 0) {
      return encodeCborHead(0, value);
    }
    return encodeCborHead(1, -1 - value);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeCborHead(2, value.byteLength), value);
  }
  if (typeof value === 'string') {
    const utf8 = new TextEncoder().encode(value);
    return concatBytes(encodeCborHead(3, utf8.byteLength), utf8);
  }
  if (value instanceof Map) {
    const parts = [encodeCborHead(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return concatBytes(...parts);
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const entries = Object.entries(value);
    const parts = [encodeCborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return concatBytes(...parts);
  }
  throw new Error('Unsupported CBOR type');
}

function padTo32Bytes(bytes) {
  if (bytes.byteLength === 32) return bytes;
  if (bytes.byteLength > 32) return bytes.slice(bytes.byteLength - 32);
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.byteLength);
  return out;
}

/**
 * Encodes an ES256 (ECDSA P-256) public key as a CTAP2-canonical COSE_Key CBOR map:
 *   { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x (32B), -3: y (32B) }
 */
export function encodeCoseEc2PublicKey(xBytes, yBytes) {
  const coseMap = new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, padTo32Bytes(xBytes)],
    [-3, padTo32Bytes(yBytes)],
  ]);
  return cborEncode(coseMap);
}

/**
 * Encodes a WebAuthn AttestationObject with format "none":
 *   { "fmt": "none", "attStmt": {}, "authData": bstr }
 */
export function encodeNoneAttestationObject(authenticatorData) {
  const attMap = new Map([
    ['fmt', 'none'],
    ['attStmt', new Map()],
    ['authData', authenticatorData],
  ]);
  return cborEncode(attMap);
}

/**
 * Builds WebAuthn authenticatorData:
 *   SHA-256(rpId) [32B] || flags [1B] || signCount [4B BE] || [attestedCredentialData]
 *
 * When attestedCredentialData is included (registration):
 *   AAGUID [16 zero bytes] || credIdLen [2B BE] || credentialId || cosePublicKey
 */
export async function buildAuthenticatorData({
  rpId,
  flags,
  signCount = 0,
  credentialId = null,
  cosePublicKey = null,
}) {
  const rpIdBytes = new TextEncoder().encode(rpId);
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', rpIdBytes));

  const flagsByte = new Uint8Array([flags & 0xff]);
  const counterBytes = new Uint8Array(4);
  new DataView(counterBytes.buffer).setUint32(0, signCount >>> 0, false);

  if ((flags & FLAG_AT) !== 0 && credentialId && cosePublicKey) {
    const aaguid = new Uint8Array(16); // 16 zero-byte AAGUID for software/synced provider
    const credIdLen = new Uint8Array(2);
    new DataView(credIdLen.buffer).setUint16(0, credentialId.byteLength, false);
    return concatBytes(rpIdHash, flagsByte, counterBytes, aaguid, credIdLen, credentialId, cosePublicKey);
  }

  return concatBytes(rpIdHash, flagsByte, counterBytes);
}

/**
 * Builds W3C WebAuthn CollectedClientData JSON bytes.
 */
export function buildClientDataJson({ type, challengeBase64Url, origin }) {
  const json = JSON.stringify({
    type,
    challenge: challengeBase64Url,
    origin,
    crossOrigin: false,
  });
  return new TextEncoder().encode(json);
}

/**
 * Converts a WebCrypto ECDSA P-256 raw IEEE P1363 signature (64 bytes: r || s)
 * into ASN.1 DER format required by WebAuthn Relying Parties (including Yubico).
 */
export function rawEcdsaToDer(rawSig) {
  const bytes = rawSig instanceof Uint8Array ? rawSig : new Uint8Array(rawSig);
  if (bytes.byteLength !== 64) {
    throw new Error(`Expected 64-byte raw P-256 signature, got ${bytes.byteLength}`);
  }

  function encodeDerInteger(slice) {
    let start = 0;
    while (start < slice.length - 1 && slice[start] === 0x00) {
      start += 1;
    }
    let trimmed = slice.slice(start);
    // Prepend 0x00 if MSB is 1 so ASN.1 treats the integer as positive
    if ((trimmed[0] & 0x80) !== 0) {
      const padded = new Uint8Array(trimmed.length + 1);
      padded[0] = 0x00;
      padded.set(trimmed, 1);
      trimmed = padded;
    }
    return concatBytes(new Uint8Array([0x02, trimmed.length]), trimmed);
  }

  const rDer = encodeDerInteger(bytes.slice(0, 32));
  const sDer = encodeDerInteger(bytes.slice(32, 64));
  const bodyLen = rDer.byteLength + sDer.byteLength;
  return concatBytes(new Uint8Array([0x30, bodyLen]), rDer, sDer);
}

/**
 * Executes a full WebAuthn ES256 Registration Ceremony using WebCrypto.
 * Returns both the serialized response to send to the page AND the credential record to persist.
 */
export async function performRegistrationCeremony({
  verifiedRpId,
  verifiedOrigin,
  publicKeyOptions,
  existingCredentials = [],
}) {
  // Check excludeCredentials — reject with InvalidStateError if any already exist
  const excludeList = Array.isArray(publicKeyOptions.excludeCredentials)
    ? publicKeyOptions.excludeCredentials
    : [];
  if (excludeList.length > 0 && existingCredentials.length > 0) {
    const excludedIds = new Set(excludeList.map((c) => c.id));
    const conflict = existingCredentials.find(
      (c) => c.rpId === verifiedRpId && excludedIds.has(c.credentialId)
    );
    if (conflict) {
      const err = new Error('A passkey for this account already exists in AegisKey.');
      err.name = 'InvalidStateError';
      throw err;
    }
  }

  // Generate ES256 (ECDSA P-256) key pair
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  // Random 32-byte credential ID
  const credentialIdBytes = new Uint8Array(32);
  crypto.getRandomValues(credentialIdBytes);
  const credentialIdB64Url = bytesToBase64Url(credentialIdBytes);

  // Export public key JWK (for COSE x/y) + SPKI (for response.getPublicKey()) + private JWK
  const [publicJwk, privateJwk, spkiBuf] = await Promise.all([
    crypto.subtle.exportKey('jwk', keyPair.publicKey),
    crypto.subtle.exportKey('jwk', keyPair.privateKey),
    crypto.subtle.exportKey('spki', keyPair.publicKey),
  ]);

  const cosePublicKey = encodeCoseEc2PublicKey(
    base64UrlToBytes(publicJwk.x),
    base64UrlToBytes(publicJwk.y)
  );

  const authData = await buildAuthenticatorData({
    rpId: verifiedRpId,
    flags: REGISTRATION_FLAGS,
    signCount: 0,
    credentialId: credentialIdBytes,
    cosePublicKey,
  });

  const attestationObject = encodeNoneAttestationObject(authData);
  const clientDataJSON = buildClientDataJson({
    type: 'webauthn.create',
    challengeBase64Url: publicKeyOptions.challenge,
    origin: verifiedOrigin,
  });

  const nowIso = new Date().toISOString();
  const credentialRecord = {
    credentialId: credentialIdB64Url,
    rpId: verifiedRpId,
    origin: verifiedOrigin,
    userHandle: publicKeyOptions.user?.id || '',
    userName: publicKeyOptions.user?.name || '',
    userDisplayName: publicKeyOptions.user?.displayName || publicKeyOptions.user?.name || '',
    privateKeyJwk: privateJwk,
    publicKeySpki: bytesToBase64Url(new Uint8Array(spkiBuf)),
    signCount: 0,
    transports: ['internal', 'hybrid'],
    createdAt: nowIso,
    lastUsedAt: null,
  };

  const serializedCredential = {
    id: credentialIdB64Url,
    rawId: credentialIdB64Url,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: bytesToBase64Url(clientDataJSON),
      attestationObject: bytesToBase64Url(attestationObject),
      authenticatorData: bytesToBase64Url(authData),
      publicKey: bytesToBase64Url(new Uint8Array(spkiBuf)),
      publicKeyAlgorithm: -7,
      transports: ['internal', 'hybrid'],
    },
    clientExtensionResults: {},
  };

  return { credentialRecord, serializedCredential };
}

/**
 * Executes a full WebAuthn ES256 Authentication (Assertion) Ceremony using WebCrypto.
 * Increments signCount, signs authenticatorData || SHA-256(clientDataJSON), converts
 * signature to ASN.1 DER, and returns the serialized assertion + nextSignCount.
 */
export async function performAssertionCeremony({
  verifiedRpId,
  verifiedOrigin,
  challengeBase64Url,
  credentialRecord,
}) {
  const nextSignCount = (Number(credentialRecord.signCount) || 0) + 1;

  const authData = await buildAuthenticatorData({
    rpId: verifiedRpId,
    flags: AUTHENTICATION_FLAGS,
    signCount: nextSignCount,
  });

  const clientDataJSON = buildClientDataJson({
    type: 'webauthn.get',
    challengeBase64Url,
    origin: verifiedOrigin,
  });

  const clientDataHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', clientDataJSON)
  );
  const signedPayload = concatBytes(authData, clientDataHash);

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    credentialRecord.privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );

  const rawSignature = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      signedPayload
    )
  );
  const derSignature = rawEcdsaToDer(rawSignature);

  const serializedAssertion = {
    id: credentialRecord.credentialId,
    rawId: credentialRecord.credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: bytesToBase64Url(clientDataJSON),
      authenticatorData: bytesToBase64Url(authData),
      signature: bytesToBase64Url(derSignature),
      userHandle: credentialRecord.userHandle || null,
    },
    clientExtensionResults: {},
  };

  return {
    nextSignCount,
    lastUsedAt: new Date().toISOString(),
    serializedAssertion,
  };
}
