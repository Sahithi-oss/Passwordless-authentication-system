/**
 * AegisKey Extension Backend API Client
 *
 * Security Note:
 * - Runs ONLY inside the privileged extension background service worker and popup.
 * - Never loaded into webpage content scripts.
 * - Uses HttpOnly session cookies via credentials: 'include'.
 */

export const DEFAULT_API_BASE = 'http://localhost:8080/api';
export const DEFAULT_WEB_APP_URL = 'http://localhost:5173';
export const DEFAULT_API_TIMEOUT_MS = 8000;

async function apiRequest(endpoint, options = {}) {
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_API_TIMEOUT_MS;
  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), timeoutMs);

  const config = {
    method: options.method || 'GET',
    credentials: 'include',
    signal: controller.signal,
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(options.headers || {}),
    },
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
  };

  let response;
  try {
    response = await fetch(`${DEFAULT_API_BASE}${endpoint}`, config);
  } catch (err) {
    if (err && err.name === 'AbortError') {
      const timeoutErr = new Error(`AegisKey backend request timed out after ${timeoutMs}ms.`);
      timeoutErr.isTimeout = true;
      timeoutErr.isNetworkError = true;
      throw timeoutErr;
    }
    if (err && typeof err === 'object') {
      err.isNetworkError = true;
    }
    throw err;
  } finally {
    clearTimeout(timerId);
  }

  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await response.json();
  }

  if (!response.ok) {
    const err = new Error(
      (data && data.message) || `API Error (HTTP ${response.status})`
    );
    err.status = response.status;
    throw err;
  }
  return data;
}

export const extensionApi = {
  getCurrentSession(options = {}) {
    return apiRequest('/auth/me', { method: 'GET', ...options });
  },

  loginWithPassword(email, password) {
    return apiRequest('/auth/login', {
      method: 'POST',
      body: { email, password },
    });
  },

  logout() {
    return apiRequest('/auth/logout', { method: 'POST' });
  },

  listWebsites(options = {}) {
    return apiRequest('/websites', { method: 'GET', ...options });
  },

  matchWebsitesByHostname(hostname) {
    return apiRequest(`/websites/match?hostname=${encodeURIComponent(hostname)}`, {
      method: 'GET',
    });
  },

  updateWebsitePasskeyStatus(id, passkeyStatus) {
    return apiRequest(`/websites/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: { passkeyStatus },
    });
  },

  recordCredentialEvent(payload) {
    return apiRequest('/websites/credential-event', {
      method: 'POST',
      body: payload,
    });
  },

  // Zero-Knowledge Encrypted Vault Sync APIs (Ciphertext Only)
  getVaultMeta() {
    return apiRequest('/vault/meta', { method: 'GET' });
  },

  putVaultMeta(payload) {
    return apiRequest('/vault/meta', {
      method: 'PUT',
      body: payload,
    });
  },

  listVaultCredentials() {
    return apiRequest('/vault/credentials', { method: 'GET' });
  },

  createVaultCredential(payload) {
    return apiRequest('/vault/credentials', {
      method: 'POST',
      body: payload,
    });
  },

  updateVaultCredential(id, payload) {
    return apiRequest(`/vault/credentials/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: payload,
    });
  },

  deleteVaultCredential(id) {
    return apiRequest(`/vault/credentials/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  recordVaultActivity(eventType, description) {
    return apiRequest('/vault/activity', {
      method: 'POST',
      body: { eventType, description },
    });
  },

  getDashboardSummary() {
    return apiRequest('/dashboard/summary', { method: 'GET' });
  },
};
