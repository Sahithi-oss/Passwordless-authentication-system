const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api';

async function request(endpoint, options = {}) {
  const config = {
    method: options.method || 'GET',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(options.headers || {}),
    },
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
  };

  const response = await fetch(`${API_BASE_URL}${endpoint}`, config);
  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await response.json();
  }

  if (!response.ok) {
    const errorMessage =
      (data && data.message) ||
      `Request failed with HTTP status ${response.status}`;
    const error = new Error(errorMessage);
    error.status = response.status;
    error.fieldErrors = data?.fieldErrors || null;
    throw error;
  }

  return data;
}

export const authApi = {
  registerUser(payload) {
    return request('/auth/register', { method: 'POST', body: payload });
  },

  loginWithPassword(payload) {
    return request('/auth/login', { method: 'POST', body: payload });
  },

  getRegisterOptions(payload) {
    return request('/auth/register/options', { method: 'POST', body: payload });
  },

  verifyRegistration(payload) {
    return request('/auth/register/verify', { method: 'POST', body: payload });
  },

  getLoginOptions(payload) {
    return request('/auth/login/options', { method: 'POST', body: payload });
  },

  verifyLogin(payload) {
    return request('/auth/login/verify', { method: 'POST', body: payload });
  },

  getCurrentUser() {
    return request('/auth/me', { method: 'GET' });
  },

  logout() {
    return request('/auth/logout', { method: 'POST' });
  },

  getComparisonMetrics() {
    return request('/auth/comparison', { method: 'GET' });
  },

  listCredentials() {
    return request('/credentials', { method: 'GET' });
  },

  deleteCredential(credentialId) {
    return request(`/credentials/${credentialId}`, { method: 'DELETE' });
  },

  renameCredential(credentialId, displayName) {
    return request(`/credentials/${credentialId}`, {
      method: 'PATCH',
      body: { displayName },
    });
  },

  // Website Vault APIs
  listWebsites() {
    return request('/websites', { method: 'GET' });
  },

  getWebsite(id) {
    return request(`/websites/${id}`, { method: 'GET' });
  },

  createWebsite(payload) {
    return request('/websites', { method: 'POST', body: payload });
  },

  updateWebsite(id, payload) {
    return request(`/websites/${id}`, { method: 'PUT', body: payload });
  },

  updateWebsiteStatus(id, passkeyStatus) {
    return request(`/websites/${id}/status`, {
      method: 'PATCH',
      body: { passkeyStatus },
    });
  },

  initiateWebsitePasskey(id) {
    return request(`/websites/${id}/credential/initiate`, {
      method: 'POST',
    });
  },

  recordWebsiteCredentialEvent(payload) {
    return request('/websites/credential-event', {
      method: 'POST',
      body: payload,
    });
  },

  deleteWebsite(id) {
    return request(`/websites/${id}`, { method: 'DELETE' });
  },

  // Dashboard Summary & Security Activity APIs
  getDashboardSummary() {
    return request('/dashboard/summary', { method: 'GET' });
  },

  getSecurityActivity() {
    return request('/security/activity', { method: 'GET' });
  },

  // Zero-Knowledge Encrypted Vault APIs (Phase 5 & 6 — metadata & ciphertext only)
  getVaultMeta() {
    return request('/vault/meta', { method: 'GET' });
  },

  listVaultCredentials() {
    return request('/vault/credentials', { method: 'GET' });
  },

  updateVaultCredential(id, payload) {
    return request(`/vault/credentials/${id}`, {
      method: 'PUT',
      body: payload,
    });
  },

  deleteVaultCredential(id) {
    return request(`/vault/credentials/${id}`, { method: 'DELETE' });
  },
};
