import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { authApi } from '../services/api';
import {
  isWebAuthnSupported,
  prepareCreationOptions,
  serializeRegistrationCredential,
  prepareRequestOptions,
  serializeAssertionCredential,
  formatWebAuthnError,
} from '../utils/webauthn';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loadingSession, setLoadingSession] = useState(true);
  const [notification, setNotification] = useState(null);

  const showNotification = useCallback((type, message) => {
    setNotification({ type, message, id: Date.now() });
  }, []);

  const clearNotification = useCallback(() => {
    setNotification(null);
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const current = await authApi.getCurrentUser();
      if (current && current.authenticated) {
        setUser(current);
      } else {
        setUser(null);
      }
    } catch {
      setUser(null);
    } finally {
      setLoadingSession(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  const registerAccount = async (formData) => {
    const response = await authApi.registerUser(formData);
    setUser(response);
    return response;
  };

  const loginWithPassword = async (email, password) => {
    const startTime = performance.now();
    const response = await authApi.loginWithPassword({ email, password });
    const roundTripMs = Math.round((performance.now() - startTime) * 100) / 100;
    const enriched = { ...response, clientRoundTripMs: roundTripMs };
    setUser(enriched);
    return enriched;
  };

  /**
   * Executes the complete W3C WebAuthn Passkey Registration Ceremony:
   * 1. POST /api/auth/register/options
   * 2. Convert challenge & user.id from base64url to ArrayBuffer
   * 3. navigator.credentials.create({ publicKey })
   * 4. Serialize attestationObject & clientDataJSON to base64url
   * 5. POST /api/auth/register/verify
   */
  const registerPasskey = async ({ email, credentialName, authenticatorAttachment } = {}) => {
    if (!isWebAuthnSupported()) {
      throw new Error('WebAuthn is not supported in this browser environment.');
    }

    const optionsPayload = await authApi.getRegisterOptions({
      email: email || user?.email,
      credentialName: credentialName || 'Device Passkey',
      ...(authenticatorAttachment && authenticatorAttachment !== 'any'
        ? { authenticatorAttachment }
        : {}),
    });

    const publicKey = prepareCreationOptions(optionsPayload.publicKey);
    let credential;
    try {
      credential = await navigator.credentials.create({ publicKey });
    } catch (domErr) {
      throw new Error(formatWebAuthnError(domErr));
    }

    if (!credential) {
      throw new Error('Passkey creation returned no credential.');
    }

    const serialized = serializeRegistrationCredential(credential);
    const verifyResult = await authApi.verifyRegistration({
      ceremonyId: optionsPayload.ceremonyId,
      credentialName: credentialName || 'Device Passkey',
      credential: serialized,
    });

    if (verifyResult.user) {
      setUser(verifyResult.user);
    }
    return verifyResult;
  };

  /**
   * Executes the complete W3C WebAuthn Passkey Authentication Ceremony:
   * 1. POST /api/auth/login/options
   * 2. Convert challenge & allowCredentials[].id from base64url to ArrayBuffer
   * 3. navigator.credentials.get({ publicKey })
   * 4. Serialize authenticatorData, clientDataJSON, signature, userHandle to base64url
   * 5. POST /api/auth/login/verify
   */
  const loginWithPasskey = async (email) => {
    if (!isWebAuthnSupported()) {
      throw new Error('WebAuthn is not supported in this browser environment.');
    }

    const startTime = performance.now();
    const optionsPayload = await authApi.getLoginOptions({
      email: email ? email.trim() : null,
    });

    const publicKey = prepareRequestOptions(optionsPayload.publicKey);
    let assertion;
    try {
      assertion = await navigator.credentials.get({ publicKey });
    } catch (domErr) {
      throw new Error(formatWebAuthnError(domErr));
    }

    if (!assertion) {
      throw new Error('Passkey authentication returned no assertion.');
    }

    const serialized = serializeAssertionCredential(assertion);
    const verifiedSession = await authApi.verifyLogin({
      ceremonyId: optionsPayload.ceremonyId,
      credential: serialized,
    });

    const roundTripMs = Math.round((performance.now() - startTime) * 100) / 100;
    const enriched = { ...verifiedSession, clientRoundTripMs: roundTripMs };
    setUser(enriched);
    return enriched;
  };

  const logout = async () => {
    await authApi.logout();
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loadingSession,
        notification,
        showNotification,
        clearNotification,
        refreshSession,
        registerAccount,
        loginWithPassword,
        registerPasskey,
        loginWithPasskey,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
