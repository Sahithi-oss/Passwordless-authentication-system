/**
 * W3C WebAuthn / FIDO2 Binary & Base64URL Serialization Utilities
 *
 * Security Note:
 * WebAuthn browser APIs (navigator.credentials.create / get) operate on raw binary
 * ArrayBuffers, whereas REST JSON payloads require RFC 4648 Section 5 Base64URL
 * encoding (using '-' and '_' without '=' padding).
 */

export function isWebAuthnSupported() {
  return (
    typeof window !== 'undefined' &&
    window.PublicKeyCredential !== undefined &&
    typeof navigator !== 'undefined' &&
    navigator.credentials !== undefined &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  );
}

/**
 * Converts a Base64URL-encoded string into an ArrayBuffer.
 */
export function base64UrlToArrayBuffer(base64url) {
  if (!base64url || typeof base64url !== 'string') {
    throw new Error('Invalid base64url string provided for binary conversion');
  }
  const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = (4 - (base64.length % 4)) % 4;
  const padded = base64 + '='.repeat(padLength);
  const binaryString = window.atob(padded);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i += 1) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Converts an ArrayBuffer or TypedArray into a Base64URL-encoded string without padding.
 */
export function arrayBufferToBase64Url(buffer) {
  if (!buffer) {
    return null;
  }
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window
    .btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Transforms backend PublicKeyCredentialCreationOptions JSON into binary fields
 * required by navigator.credentials.create({ publicKey }).
 */
export function prepareCreationOptions(publicKeyOptions) {
  if (!publicKeyOptions || !publicKeyOptions.challenge || !publicKeyOptions.user) {
    throw new Error('Malformed WebAuthn registration options received from server');
  }

  const excludeCredentials = Array.isArray(publicKeyOptions.excludeCredentials)
    ? publicKeyOptions.excludeCredentials.map((cred) => ({
        ...cred,
        id: base64UrlToArrayBuffer(cred.id),
      }))
    : [];

  return {
    ...publicKeyOptions,
    challenge: base64UrlToArrayBuffer(publicKeyOptions.challenge),
    user: {
      ...publicKeyOptions.user,
      id: base64UrlToArrayBuffer(publicKeyOptions.user.id),
    },
    excludeCredentials,
  };
}

/**
 * Serializes the AuthenticatorAttestationResponse from navigator.credentials.create()
 * into a JSON-compatible object using Base64URL encoding for Yubico server verification.
 */
export function serializeRegistrationCredential(credential) {
  if (!credential || !credential.response) {
    throw new Error('Authenticator did not return a valid registration credential');
  }

  const response = credential.response;
  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : [];

  return {
    id: credential.id,
    rawId: arrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: arrayBufferToBase64Url(response.attestationObject),
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      transports,
    },
    clientExtensionResults:
      typeof credential.getClientExtensionResults === 'function'
        ? credential.getClientExtensionResults()
        : {},
  };
}

/**
 * Transforms backend PublicKeyCredentialRequestOptions JSON into binary fields
 * required by navigator.credentials.get({ publicKey }).
 */
export function prepareRequestOptions(publicKeyOptions) {
  if (!publicKeyOptions || !publicKeyOptions.challenge) {
    throw new Error('Malformed WebAuthn authentication options received from server');
  }

  const allowCredentials = Array.isArray(publicKeyOptions.allowCredentials)
    ? publicKeyOptions.allowCredentials.map((cred) => ({
        ...cred,
        id: base64UrlToArrayBuffer(cred.id),
      }))
    : undefined;

  return {
    ...publicKeyOptions,
    challenge: base64UrlToArrayBuffer(publicKeyOptions.challenge),
    ...(allowCredentials ? { allowCredentials } : {}),
  };
}

/**
 * Serializes the AuthenticatorAssertionResponse from navigator.credentials.get()
 * into a JSON-compatible object using Base64URL encoding for Yubico server verification.
 */
export function serializeAssertionCredential(credential) {
  if (!credential || !credential.response) {
    throw new Error('Authenticator did not return a valid assertion response');
  }

  const response = credential.response;
  const serializedResponse = {
    authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
    clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
    signature: arrayBufferToBase64Url(response.signature),
  };

  if (response.userHandle && response.userHandle.byteLength > 0) {
    serializedResponse.userHandle = arrayBufferToBase64Url(response.userHandle);
  }

  return {
    id: credential.id,
    rawId: arrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    response: serializedResponse,
    clientExtensionResults:
      typeof credential.getClientExtensionResults === 'function'
        ? credential.getClientExtensionResults()
        : {},
  };
}

/**
 * Translates browser DOMExceptions from WebAuthn ceremonies into clear user messages.
 */
export function formatWebAuthnError(error) {
  if (!error) {
    return 'An unexpected passkey error occurred.';
  }
  if (error.name === 'NotAllowedError') {
    return 'Passkey sign-in was cancelled, timed out, or not approved.';
  }
  if (error.name === 'InvalidStateError') {
    return 'A passkey is already registered on this device for this account.';
  }
  if (error.name === 'SecurityError') {
    return 'Security check failed. Make sure you are on a trusted HTTPS or localhost address.';
  }
  if (error.name === 'NotSupportedError') {
    return 'Your browser or device does not support this passkey option.';
  }
  return error.message || 'Passkey operation failed.';
}
