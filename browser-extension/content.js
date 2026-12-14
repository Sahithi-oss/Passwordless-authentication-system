/**
 * AegisKey Isolated Content Script — WebAuthn Nonce Bridge
 *
 * Security & Privacy Guarantees:
 * 1. Runs at document_start BEFORE webauthn-interceptor.js (MAIN) so it locks onto
 *    the per-page cryptographic nonce before any page script can execute.
 * 2. Validates event.source === window, event.origin === window.location.origin, and
 *    msg.nonce === pageNonce on every intercepted WebAuthn message.
 * 3. Never runs on the AegisKey dashboard origin (http://localhost:5173).
 * 4. Injects NOTHING into the page DOM (no in-page banners or cards).
 */

(function initAegisKeyIsolatedContent() {
  if (window.__AEGISKEY_CONTENT_INITIALIZED__) {
    return;
  }
  window.__AEGISKEY_CONTENT_INITIALIZED__ = true;

  const DASHBOARD_ORIGINS = new Set([
    'http://localhost:5173',
    'http://127.0.0.1:5173',
  ]);

  const currentOrigin = window.location ? window.location.origin : '';

  if (
    !currentOrigin ||
    DASHBOARD_ORIGINS.has(currentOrigin) ||
    window !== window.top ||
    typeof chrome === 'undefined' ||
    !chrome.runtime ||
    !chrome.runtime.sendMessage
  ) {
    return;
  }

  // Per-page nonce locked on the very first AEGIS_BRIDGE_INIT message from MAIN world
  let lockedPageNonce = null;

  function postResponseToMain(requestId, payload) {
    if (!lockedPageNonce) return;
    window.postMessage(
      {
        channel: 'AEGIS_WEBAUTHN_RESPONSE',
        nonce: lockedPageNonce,
        requestId,
        ...payload,
      },
      currentOrigin
    );
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== currentOrigin) {
      return;
    }
    const msg = event.data;
    if (!msg || typeof msg !== 'object') {
      return;
    }

    // 1. One-time nonce handshake (accepts ONLY the first init before page scripts run)
    if (msg.channel === 'AEGIS_BRIDGE_INIT') {
      if (lockedPageNonce === null && typeof msg.nonce === 'string' && msg.nonce.length === 32) {
        lockedPageNonce = msg.nonce;
      }
      return;
    }

    // Reject any spoofed message without the exact per-page nonce
    if (!lockedPageNonce || msg.nonce !== lockedPageNonce) {
      return;
    }

    // 2. Intercepted navigator.credentials.create / .get request
    if (msg.channel === 'AEGIS_WEBAUTHN_REQUEST' && msg.requestId) {
      chrome.runtime.sendMessage(
        {
          type: 'AEGIS_WEBAUTHN_INTERCEPT',
          requestId: msg.requestId,
          operation: msg.operation,
          publicKey: msg.publicKey,
        },
        (response) => {
          if (chrome.runtime.lastError || !response) {
            postResponseToMain(msg.requestId, {
              action: 'FALLBACK_NATIVE',
            });
            return;
          }
          postResponseToMain(msg.requestId, response);
        }
      );
      return;
    }

    // 3. AbortSignal notification from MAIN world
    if (msg.channel === 'AEGIS_WEBAUTHN_ABORT' && msg.requestId) {
      chrome.runtime.sendMessage({
        type: 'AEGIS_WEBAUTHN_ABORT',
        requestId: msg.requestId,
      });
      return;
    }

    // 4. Site accepted the newly registered passkey (2xx verify response)
    if (msg.channel === 'AEGIS_REGISTRATION_ACCEPTED' && msg.credentialId) {
      chrome.runtime.sendMessage({
        type: 'AEGIS_REGISTRATION_ACCEPTED',
        credentialId: msg.credentialId,
        rpId: msg.rpId,
        origin: currentOrigin,
        websiteVaultId: msg.websiteVaultId || null,
      });
    }
  });
})();
