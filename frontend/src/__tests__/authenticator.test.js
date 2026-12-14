import { describe, it, expect } from 'vitest';
import {
  REGISTRATION_FLAGS,
  AUTHENTICATION_FLAGS,
  base64UrlToBytes,
  encodeCoseEc2PublicKey,
  buildAuthenticatorData,
  rawEcdsaToDer,
  validateRpIdForOrigin,
  performRegistrationCeremony,
  performAssertionCeremony,
} from '../../../browser-extension/authenticator.js';

describe('AegisKey Phase 3 — WebAuthn Authenticator Cryptographic Engine', () => {
  it('1. validates RP ID strictly against browser-verified origin and rejects lookalikes & TLDs', () => {
    expect(validateRpIdForOrigin('http://localhost:8081', 'localhost')).toEqual({
      valid: true,
      rpId: 'localhost',
      origin: 'http://localhost:8081',
    });
    expect(validateRpIdForOrigin('https://accounts.google.com', 'google.com').valid).toBe(true);
    expect(validateRpIdForOrigin('https://evil-google.com', 'google.com').valid).toBe(false);
    expect(validateRpIdForOrigin('https://google.com.attacker.com', 'google.com').valid).toBe(false);
    expect(validateRpIdForOrigin('https://accounts.google.com', 'com').valid).toBe(false);
    expect(validateRpIdForOrigin('http://example.com', 'example.com').valid).toBe(false);
  });

  it('2. encodes canonical 77-byte COSE_Key (ES256 P-256)', () => {
    const x = new Uint8Array(32).fill(0x11);
    const y = new Uint8Array(32).fill(0x22);
    const cose = encodeCoseEc2PublicKey(x, y);

    expect(cose.byteLength).toBe(77);
    expect(cose[0]).toBe(0xa5); // CBOR map of 5 items
    expect(cose[1]).toBe(0x01); // kty (1)
    expect(cose[2]).toBe(0x02); // EC2 (2)
    expect(cose[3]).toBe(0x03); // alg (3)
    expect(cose[4]).toBe(0x26); // ES256 (-7)
    expect(cose[5]).toBe(0x20); // crv (-1)
    expect(cose[6]).toBe(0x01); // P-256 (1)
  });

  it('3. builds spec-compliant authenticatorData for registration (164B) and authentication (37B)', async () => {
    const credId = new Uint8Array(32).fill(0xaa);
    const cose = encodeCoseEc2PublicKey(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2));

    const regAuthData = await buildAuthenticatorData({
      rpId: 'localhost',
      flags: REGISTRATION_FLAGS,
      signCount: 0,
      credentialId: credId,
      cosePublicKey: cose,
    });
    expect(regAuthData.byteLength).toBe(164);
    expect(regAuthData[32]).toBe(0x5d); // UP|UV|BE|BS|AT
    expect(new DataView(regAuthData.buffer).getUint32(33, false)).toBe(0);
    // 16-byte zero AAGUID at bytes 37..52
    expect(Array.from(regAuthData.slice(37, 53)).every((b) => b === 0)).toBe(true);
    // 2-byte credential ID length = 32 at bytes 53..54
    expect(new DataView(regAuthData.buffer).getUint16(53, false)).toBe(32);

    const authAuthData = await buildAuthenticatorData({
      rpId: 'localhost',
      flags: AUTHENTICATION_FLAGS,
      signCount: 7,
    });
    expect(authAuthData.byteLength).toBe(37);
    expect(authAuthData[32]).toBe(0x1d); // UP|UV|BE|BS (AT=0)
    expect(new DataView(authAuthData.buffer).getUint32(33, false)).toBe(7);
  });

  it('4. converts IEEE P1363 raw r||s signature to ASN.1 DER with high-bit padding', () => {
    const raw = new Uint8Array(64);
    raw[0] = 0x80; // MSB set -> requires leading 0x00 in ASN.1 INTEGER
    raw[31] = 0x01;
    raw[32] = 0x00; // leading zero -> should be stripped
    raw[33] = 0x7f; // MSB clear -> no extra 0x00 needed
    raw[63] = 0x02;

    const der = rawEcdsaToDer(raw);
    expect(der[0]).toBe(0x30); // SEQUENCE
    expect(der[2]).toBe(0x02); // INTEGER r
    expect(der[3]).toBe(33);   // 32 bytes + 1 zero-pad byte
    expect(der[4]).toBe(0x00);
    expect(der[5]).toBe(0x80);
  });

  it('5. performs full WebCrypto registration + assertion ceremony, enforces excludeCredentials, and increments signCount', async () => {
    const { credentialRecord, serializedCredential } = await performRegistrationCeremony({
      verifiedRpId: 'localhost',
      verifiedOrigin: 'http://localhost:8081',
      publicKeyOptions: {
        challenge: 'cmVnLWNoYWxsZW5nZQ',
        user: { id: 'dXNlci1oYW5kbGUtMQ', name: 'alice@demo.local', displayName: 'Alice' },
        excludeCredentials: [],
      },
      existingCredentials: [],
    });

    expect(serializedCredential.type).toBe('public-key');
    expect(base64UrlToBytes(serializedCredential.id).byteLength).toBe(32);
    expect(serializedCredential.response.publicKeyAlgorithm).toBe(-7);

    // excludeCredentials match must throw InvalidStateError
    await expect(
      performRegistrationCeremony({
        verifiedRpId: 'localhost',
        verifiedOrigin: 'http://localhost:8081',
        publicKeyOptions: {
          challenge: 'cmVnLWNoYWxsZW5nZQ',
          user: { id: 'dXNlci1oYW5kbGUtMQ', name: 'alice@demo.local' },
          excludeCredentials: [{ id: credentialRecord.credentialId, type: 'public-key' }],
        },
        existingCredentials: [credentialRecord],
      })
    ).rejects.toMatchObject({ name: 'InvalidStateError' });

    // Assertion ceremony increments signCount and outputs DER signature + userHandle
    const assertion = await performAssertionCeremony({
      verifiedRpId: 'localhost',
      verifiedOrigin: 'http://localhost:8081',
      challengeBase64Url: 'bG9naW4tY2hhbGxlbmdl',
      credentialRecord,
    });

    expect(assertion.nextSignCount).toBe(1);
    expect(assertion.serializedAssertion.response.userHandle).toBe('dXNlci1oYW5kbGUtMQ');
    const derBytes = base64UrlToBytes(assertion.serializedAssertion.response.signature);
    expect(derBytes[0]).toBe(0x30); // ASN.1 DER SEQUENCE
  });

  it('6. verifies real ECDSA P-256 assertion signature against exported SPKI public key and rejects tampered payloads', async () => {
    const { credentialRecord, serializedCredential } = await performRegistrationCeremony({
      verifiedRpId: 'localhost',
      verifiedOrigin: 'http://localhost:8081',
      publicKeyOptions: {
        challenge: 'cmVnLWNoYWxsZW5nZS12ZXJpZnk',
        user: { id: 'dXNlci12ZXJpZnktMQ', name: 'crypto@demo.local', displayName: 'Crypto User' },
        excludeCredentials: [],
      },
      existingCredentials: [],
    });

    const assertion = await performAssertionCeremony({
      verifiedRpId: 'localhost',
      verifiedOrigin: 'http://localhost:8081',
      challengeBase64Url: 'YXNzZXJ0aW9uLWNoYWxsZW5nZS0x',
      credentialRecord,
    });

    // Helper: decode ASN.1 DER ECDSA signature back to 64-byte IEEE P1363 (r || s) for WebCrypto verify
    function derToRawP256(der) {
      expect(der[0]).toBe(0x30);
      let offset = 2;
      expect(der[offset]).toBe(0x02);
      const rLen = der[offset + 1];
      const rBytes = der.slice(offset + 2, offset + 2 + rLen);
      offset += 2 + rLen;
      expect(der[offset]).toBe(0x02);
      const sLen = der[offset + 1];
      const sBytes = der.slice(offset + 2, offset + 2 + sLen);

      const to32 = (b) => {
        const trimmed = b.length > 32 ? b.slice(b.length - 32) : b;
        const out = new Uint8Array(32);
        out.set(trimmed, 32 - trimmed.length);
        return out;
      };
      const raw = new Uint8Array(64);
      raw.set(to32(rBytes), 0);
      raw.set(to32(sBytes), 32);
      return raw;
    }

    const spkiBytes = base64UrlToBytes(serializedCredential.response.publicKey);
    const publicKey = await crypto.subtle.importKey(
      'spki',
      spkiBytes,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );

    const authData = base64UrlToBytes(assertion.serializedAssertion.response.authenticatorData);
    const clientDataJSON = base64UrlToBytes(assertion.serializedAssertion.response.clientDataJSON);
    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataJSON));
    const signedPayload = new Uint8Array(authData.length + clientDataHash.length);
    signedPayload.set(authData, 0);
    signedPayload.set(clientDataHash, authData.length);

    // Verify rpIdHash in authenticatorData[0..31] matches SHA-256("localhost")
    const expectedRpIdHash = new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode('localhost'))
    );
    expect(Array.from(authData.slice(0, 32))).toEqual(Array.from(expectedRpIdHash));

    // Verify collected clientDataJSON fields
    const parsedClientData = JSON.parse(new TextDecoder().decode(clientDataJSON));
    expect(parsedClientData).toEqual({
      type: 'webauthn.get',
      challenge: 'YXNzZXJ0aW9uLWNoYWxsZW5nZS0x',
      origin: 'http://localhost:8081',
      crossOrigin: false,
    });

    const rawSig = derToRawP256(
      base64UrlToBytes(assertion.serializedAssertion.response.signature)
    );

    // Genuine payload must verify
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      rawSig,
      signedPayload
    );
    expect(valid).toBe(true);

    // Tampered payload (1 bit flipped in clientDataHash) must fail cryptographic verification
    const tamperedPayload = new Uint8Array(signedPayload);
    tamperedPayload[tamperedPayload.length - 1] ^= 0x01;
    const validTampered = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      rawSig,
      tamperedPayload
    );
    expect(validTampered).toBe(false);
  });

  it('7. rejects cross-host localhost spoofing (127.0.0.1 -> localhost), multi-part public suffixes, and invalid raw signatures', () => {
    expect(validateRpIdForOrigin('http://127.0.0.1:8081', 'localhost').valid).toBe(false);
    expect(validateRpIdForOrigin('http://localhost:8081', '127.0.0.1').valid).toBe(false);
    expect(validateRpIdForOrigin('https://app.example.co.uk', 'co.uk').valid).toBe(false);
    expect(validateRpIdForOrigin('https://app.example.co.uk', 'example.co.uk').valid).toBe(true);
    expect(() => rawEcdsaToDer(new Uint8Array(32))).toThrow();
  });
});
