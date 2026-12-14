/**
 * AegisKey Phase 2 & 3 — WebAuthn Interception Layer (MAIN World, document_start)
 *
 * Overrides navigator.credentials.create / .get and PublicKeyCredential capability
 * checks BEFORE any page script runs. Reconstructs spec-compliant PublicKeyCredential
 * instances (instanceof PublicKeyCredential === true) from the background service
 * worker's signed WebCrypto response.
 */
(function initAegisKeyWebAuthnInterceptor() {
  if (window.__AEGISKEY_INTERCEPTOR_INSTALLED__) {
    return;
  }
  window.__AEGISKEY_INTERCEPTOR_INSTALLED__ = true;

  const DASHBOARD_ORIGINS = new Set([
    'http://localhost:5173',
    'http://127.0.0.1:5173',
  ]);

  const currentOrigin = window.location ? window.location.origin : '';
  if (!currentOrigin || DASHBOARD_ORIGINS.has(currentOrigin)) {
    return;
  }

  if (
    typeof navigator === 'undefined' ||
    !navigator.credentials ||
    typeof navigator.credentials.create !== 'function' ||
    typeof navigator.credentials.get !== 'function'
  ) {
    return;
  }

  const isTopLevel = window === window.top;
  const isSecure = Boolean(window.isSecureContext);
  if (!isSecure) {
    return;
  }

  const nativeCreate = navigator.credentials.create.bind(navigator.credentials);
  const nativeGet = navigator.credentials.get.bind(navigator.credentials);

  // Per-page cryptographic random nonce kept strictly inside this closure
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const pageNonce = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, '0')).join('');

  try {
    window.postMessage({ channel: 'AEGIS_BRIDGE_INIT', nonce: pageNonce }, currentOrigin);
  } catch {
    // Ignore
  }

  const pendingRequests = new Map();
  let requestCounter = 0;

  // Track recently created credential so we notify AegisKey ONLY after the site accepts it
  let recentPendingRegistration = null;

  if (typeof window.fetch === 'function') {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = async function observedFetch(...args) {
      const response = await nativeFetch(...args);
      if (
        recentPendingRegistration &&
        Date.now() - recentPendingRegistration.createdAt < 15000 &&
        response &&
        response.ok
      ) {
        const reqInit = args[1] || {};
        const method = String(reqInit.method || (args[0] && args[0].method) || 'GET').toUpperCase();
        if (method === 'POST' || method === 'PUT') {
          const accepted = recentPendingRegistration;
          recentPendingRegistration = null;
          try {
            window.postMessage(
              {
                channel: 'AEGIS_REGISTRATION_ACCEPTED',
                nonce: pageNonce,
                credentialId: accepted.credentialId,
                rpId: accepted.rpId,
                websiteVaultId: accepted.websiteVaultId || null,
              },
              currentOrigin
            );
          } catch {
            // Ignore
          }
        }
      }
      return response;
    };
  }

  function toBase64Url(input) {
    if (!input) return null;
    let bytes;
    if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else if (typeof input === 'string') {
      return input;
    } else {
      return null;
    }
    let bin = '';
    for (let i = 0; i < bytes.byteLength; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function fromBase64UrlToArrayBuffer(b64url) {
    if (!b64url || typeof b64url !== 'string') return null;
    const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = '='.repeat((4 - (base64.length % 4)) % 4);
    const bin = atob(base64 + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes.buffer;
  }

  /**
   * Reconstructs a real-looking PublicKeyCredential (instanceof PublicKeyCredential === true)
   * with proper ArrayBuffers, response methods, getClientExtensionResults(), and toJSON().
   */
  function buildPublicKeyCredentialObject(serialized, isRegistration) {
    const pkcProto =
      typeof window.PublicKeyCredential === 'function'
        ? window.PublicKeyCredential.prototype
        : Object.prototype;
    const cred = Object.create(pkcProto);

    const rawIdBuf = fromBase64UrlToArrayBuffer(serialized.rawId);
    const clientDataBuf = fromBase64UrlToArrayBuffer(serialized.response.clientDataJSON);

    let responseObj;
    if (isRegistration) {
      const respProto =
        typeof window.AuthenticatorAttestationResponse === 'function'
          ? window.AuthenticatorAttestationResponse.prototype
          : Object.prototype;
      responseObj = Object.create(respProto);

      const attObjBuf = fromBase64UrlToArrayBuffer(serialized.response.attestationObject);
      const authDataBuf = fromBase64UrlToArrayBuffer(serialized.response.authenticatorData);
      const pubKeyBuf = fromBase64UrlToArrayBuffer(serialized.response.publicKey);
      const transports = Array.isArray(serialized.response.transports)
        ? [...serialized.response.transports]
        : ['internal', 'hybrid'];
      const alg = serialized.response.publicKeyAlgorithm ?? -7;

      Object.defineProperties(responseObj, {
        clientDataJSON: { value: clientDataBuf, enumerable: true },
        attestationObject: { value: attObjBuf, enumerable: true },
        getTransports: { value: () => [...transports], enumerable: false },
        getAuthenticatorData: { value: () => authDataBuf.slice(0), enumerable: false },
        getPublicKey: { value: () => pubKeyBuf.slice(0), enumerable: false },
        getPublicKeyAlgorithm: { value: () => alg, enumerable: false },
      });
    } else {
      const respProto =
        typeof window.AuthenticatorAssertionResponse === 'function'
          ? window.AuthenticatorAssertionResponse.prototype
          : Object.prototype;
      responseObj = Object.create(respProto);

      const authDataBuf = fromBase64UrlToArrayBuffer(serialized.response.authenticatorData);
      const sigBuf = fromBase64UrlToArrayBuffer(serialized.response.signature);
      const userHandleBuf = serialized.response.userHandle
        ? fromBase64UrlToArrayBuffer(serialized.response.userHandle)
        : null;

      Object.defineProperties(responseObj, {
        clientDataJSON: { value: clientDataBuf, enumerable: true },
        authenticatorData: { value: authDataBuf, enumerable: true },
        signature: { value: sigBuf, enumerable: true },
        userHandle: { value: userHandleBuf, enumerable: true },
      });
    }

    const extResults = serialized.clientExtensionResults || {};

    Object.defineProperties(cred, {
      id: { value: serialized.id, enumerable: true },
      rawId: { value: rawIdBuf, enumerable: true },
      type: { value: serialized.type || 'public-key', enumerable: true },
      authenticatorAttachment: {
        value: serialized.authenticatorAttachment || 'platform',
        enumerable: true,
      },
      response: { value: responseObj, enumerable: true },
      getClientExtensionResults: {
        value: () => ({ ...extResults }),
        enumerable: false,
      },
      toJSON: {
        value: () => ({
          id: serialized.id,
          rawId: serialized.rawId,
          type: serialized.type || 'public-key',
          authenticatorAttachment: serialized.authenticatorAttachment || 'platform',
          response: { ...serialized.response },
          clientExtensionResults: { ...extResults },
        }),
        enumerable: false,
      },
    });

    return cred;
  }

  function serializeCreationOptions(publicKey) {
    const excludeCredentials = Array.isArray(publicKey.excludeCredentials)
      ? publicKey.excludeCredentials.map((c) => ({
          type: c.type || 'public-key',
          id: toBase64Url(c.id),
          transports: Array.isArray(c.transports) ? [...c.transports] : undefined,
        }))
      : [];

    return {
      challenge: toBase64Url(publicKey.challenge),
      rp: publicKey.rp
        ? { id: publicKey.rp.id || undefined, name: publicKey.rp.name || undefined }
        : {},
      user: publicKey.user
        ? {
            id: toBase64Url(publicKey.user.id),
            name: publicKey.user.name || '',
            displayName: publicKey.user.displayName || publicKey.user.name || '',
          }
        : {},
      pubKeyCredParams: Array.isArray(publicKey.pubKeyCredParams)
        ? publicKey.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg }))
        : [],
      timeout: publicKey.timeout,
      attestation: publicKey.attestation || 'none',
      authenticatorSelection: publicKey.authenticatorSelection
        ? { ...publicKey.authenticatorSelection }
        : undefined,
      excludeCredentials,
    };
  }

  function serializeRequestOptions(publicKey, mediation, userActivated) {
    const allowCredentials = Array.isArray(publicKey.allowCredentials)
      ? publicKey.allowCredentials.map((c) => ({
          type: c.type || 'public-key',
          id: toBase64Url(c.id),
          transports: Array.isArray(c.transports) ? [...c.transports] : undefined,
        }))
      : [];

    return {
      challenge: toBase64Url(publicKey.challenge),
      rpId: publicKey.rpId || undefined,
      timeout: publicKey.timeout,
      userVerification: publicKey.userVerification || 'preferred',
      allowCredentials,
      mediation: mediation || 'optional',
      userActivated: Boolean(userActivated),
    };
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== currentOrigin) {
      return;
    }
    const msg = event.data;
    if (
      !msg ||
      msg.channel !== 'AEGIS_WEBAUTHN_RESPONSE' ||
      msg.nonce !== pageNonce ||
      !msg.requestId
    ) {
      return;
    }

    const entry = pendingRequests.get(msg.requestId);
    if (!entry) return;
    pendingRequests.delete(msg.requestId);
    if (entry.cleanupAbort) entry.cleanupAbort();
    entry.resolve(msg);
  });

  function sendBridgeRequest(operation, serializedPublicKey, signal) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(new DOMException('The operation was aborted.', 'AbortError'));
        return;
      }

      requestCounter += 1;
      const requestId = `ak-${Date.now()}-${requestCounter}`;

      let cleanupAbort = null;
      if (signal && typeof signal.addEventListener === 'function') {
        const onAbort = () => {
          if (!pendingRequests.has(requestId)) return;
          pendingRequests.delete(requestId);
          window.postMessage(
            { channel: 'AEGIS_WEBAUTHN_ABORT', nonce: pageNonce, requestId },
            currentOrigin
          );
          reject(new DOMException('The operation was aborted.', 'AbortError'));
        };
        signal.addEventListener('abort', onAbort, { once: true });
        cleanupAbort = () => signal.removeEventListener('abort', onAbort);
      }

      pendingRequests.set(requestId, { resolve, reject, cleanupAbort });

      window.postMessage(
        {
          channel: 'AEGIS_WEBAUTHN_REQUEST',
          nonce: pageNonce,
          requestId,
          operation,
          publicKey: serializedPublicKey,
        },
        currentOrigin
      );
    });
  }

  if (typeof window.PublicKeyCredential !== 'undefined') {
    try {
      window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () =>
        Promise.resolve(true);
      window.PublicKeyCredential.isConditionalMediationAvailable = () =>
        Promise.resolve(true);
    } catch {
      // Ignore
    }
  }

  navigator.credentials.create = async function aegisCreate(options) {
    if (!options || !options.publicKey) {
      return nativeCreate(options);
    }

    if (!isTopLevel) {
      throw new DOMException(
        'Cross-origin or embedded iframe WebAuthn requests are not supported by AegisKey.',
        'SecurityError'
      );
    }

    const serialized = serializeCreationOptions(options.publicKey);
    const bridgeResponse = await sendBridgeRequest('create', serialized, options.signal);

    if (bridgeResponse.action === 'FALLBACK_NATIVE') {
      return nativeCreate(options);
    }
    if (bridgeResponse.action === 'CANCELLED') {
      throw new DOMException(
        'The operation either timed out or was not allowed.',
        'NotAllowedError'
      );
    }
    if (bridgeResponse.action === 'ERROR') {
      throw new DOMException(
        bridgeResponse.message || 'Passkey registration failed.',
        bridgeResponse.errorName || 'NotAllowedError'
      );
    }
    if (bridgeResponse.action === 'CREDENTIAL' && bridgeResponse.credential) {
      recentPendingRegistration = {
        credentialId: bridgeResponse.credential.id,
        rpId: bridgeResponse.rpId,
        websiteVaultId: bridgeResponse.websiteVaultId || null,
        createdAt: Date.now(),
      };
      return buildPublicKeyCredentialObject(bridgeResponse.credential, true);
    }

    throw new DOMException('Unexpected response from AegisKey extension.', 'UnknownError');
  };

  navigator.credentials.get = async function aegisGet(options) {
    if (!options || !options.publicKey) {
      return nativeGet(options);
    }

    if (!isTopLevel) {
      throw new DOMException(
        'Cross-origin or embedded iframe WebAuthn requests are not supported by AegisKey.',
        'SecurityError'
      );
    }

    const userActivated =
      typeof navigator !== 'undefined' &&
      navigator.userActivation &&
      typeof navigator.userActivation.isActive === 'boolean'
        ? navigator.userActivation.isActive
        : options.mediation !== 'conditional';
    const serialized = serializeRequestOptions(options.publicKey, options.mediation, userActivated);
    const bridgeResponse = await sendBridgeRequest('get', serialized, options.signal);

    if (bridgeResponse.action === 'FALLBACK_NATIVE') {
      return nativeGet(options);
    }
    if (bridgeResponse.action === 'CANCELLED') {
      throw new DOMException(
        'The operation either timed out or was not allowed.',
        'NotAllowedError'
      );
    }
    if (bridgeResponse.action === 'ERROR') {
      throw new DOMException(
        bridgeResponse.message || 'Passkey authentication failed.',
        bridgeResponse.errorName || 'NotAllowedError'
      );
    }
    if (bridgeResponse.action === 'CREDENTIAL' && bridgeResponse.credential) {
      return buildPublicKeyCredentialObject(bridgeResponse.credential, false);
    }

    throw new DOMException('Unexpected response from AegisKey extension.', 'UnknownError');
  };
})();
