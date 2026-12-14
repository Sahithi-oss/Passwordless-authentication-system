/**
 * AegisKey Extension Authentication Helper
 *
 * Security Note:
 * - Never stores passwords, password hashes, or private keys in chrome.storage.
 * - Relies on the Spring Boot backend's authenticated session (/api/auth/me).
 */

import { extensionApi } from './api.js';

export async function checkExtensionAuth(options = {}) {
  try {
    const session = await extensionApi.getCurrentSession(options);
    if (session && session.authenticated) {
      return {
        authenticated: true,
        user: {
          userId: session.userId,
          email: session.email,
          displayName: session.displayName,
          authMethod: session.authMethod,
          passkeyCount: session.passkeyCount ?? 0,
        },
      };
    }
    return { authenticated: false, user: null };
  } catch (err) {
    return {
      authenticated: false,
      user: null,
      expired: err?.status === 401,
      networkError: Boolean(err?.isNetworkError || !err?.status),
    };
  }
}

export async function loginExtensionUser(email, password) {
  if (!email || !email.trim()) {
    throw new Error('Email address is required.');
  }
  if (!password) {
    throw new Error('Password is required.');
  }
  const session = await extensionApi.loginWithPassword(email.trim(), password);
  return {
    authenticated: true,
    user: {
      userId: session.userId,
      email: session.email,
      displayName: session.displayName,
      authMethod: session.authMethod,
      passkeyCount: session.passkeyCount ?? 0,
    },
  };
}

export async function logoutExtensionUser() {
  await extensionApi.logout();
  return { authenticated: false, user: null };
}
