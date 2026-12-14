import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { AuthProvider } from '../hooks/useAuth';
import App from '../App';
import { authApi } from '../services/api';
import {
  base64UrlToArrayBuffer,
  arrayBufferToBase64Url,
} from '../utils/webauthn';
import {
  findMatchingWebsites,
  isHostnameMatch,
  resolveOfficialPasskeyUrl,
  isValidExternalUrl,
} from '../../../browser-extension/matcher.js';

vi.mock('../services/api', () => ({
  authApi: {
    getCurrentUser: vi.fn(),
    getComparisonMetrics: vi.fn(),
    registerUser: vi.fn(),
    loginWithPassword: vi.fn(),
    getRegisterOptions: vi.fn(),
    verifyRegistration: vi.fn(),
    getLoginOptions: vi.fn(),
    verifyLogin: vi.fn(),
    listCredentials: vi.fn(),
    deleteCredential: vi.fn(),
    getVaultMeta: vi.fn(),
    listVaultCredentials: vi.fn(),
    updateVaultCredential: vi.fn(),
    deleteVaultCredential: vi.fn(),
    listWebsites: vi.fn(),
    createWebsite: vi.fn(),
    updateWebsite: vi.fn(),
    updateWebsiteStatus: vi.fn(),
    deleteWebsite: vi.fn(),
    getDashboardSummary: vi.fn(),
    getSecurityActivity: vi.fn(),
    logout: vi.fn(),
  },
}));

function renderWithRouter(initialEntry = '/') {
  return render(
    <MemoryRouter
      initialEntries={[initialEntry]}
      future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
    >
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>
  );
}

describe('Frontend & Chrome Extension Automated Test Suite — AegisKey', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authApi.getComparisonMetrics.mockResolvedValue({
      passwordSampleCount: 2,
      passwordAvgVerifyMs: 245.5,
      passkeySampleCount: 2,
      passkeyAvgVerifyMs: 2.4,
    });
    authApi.listWebsites.mockResolvedValue([]);
    authApi.getVaultMeta.mockResolvedValue({ initialized: false });
    authApi.listVaultCredentials.mockResolvedValue([]);
    authApi.getDashboardSummary.mockResolvedValue({
      totalWebsitesSaved: 0,
      totalAegisKeyPasskeysRegistered: 0,
      websitesPasskeyEnabled: 0,
      websitesNeedingPasskeySetup: 0,
      securityEventsCount: 0,
    });
    authApi.getSecurityActivity.mockResolvedValue([]);

    window.PublicKeyCredential = function PublicKeyCredential() {};
    Object.defineProperty(navigator, 'credentials', {
      value: {
        create: vi.fn(),
        get: vi.fn(),
      },
      configurable: true,
      writable: true,
    });
  });

  it('1. Registration form validation rejects mismatched or short passwords', async () => {
    authApi.getCurrentUser.mockRejectedValue(new Error('Unauthorized'));
    renderWithRouter('/register');

    fireEvent.change(screen.getByLabelText(/Full Name/i), {
      target: { value: 'Ada Lovelace' },
    });
    fireEvent.change(screen.getByLabelText(/Email Address/i), {
      target: { value: 'ada@example.edu' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'Password123' },
    });
    fireEvent.change(screen.getByLabelText(/^Confirm Password$/i), {
      target: { value: 'Different123' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Create Account/i }));

    expect(
      await screen.findByText(/Password and Confirm Password do not match/i)
    ).toBeInTheDocument();
    expect(authApi.registerUser).not.toHaveBeenCalled();
  });

  it('2. Login form validation requires email and password for password login', async () => {
    authApi.getCurrentUser.mockRejectedValue(new Error('Unauthorized'));
    renderWithRouter('/login');

    fireEvent.click(screen.getByRole('button', { name: /Sign in with Password/i }));
    expect(
      await screen.findByText(/Email address is required for password login/i)
    ).toBeInTheDocument();
    expect(authApi.loginWithPassword).not.toHaveBeenCalled();
  });

  it('3. API error handling displays backend error message on failed login', async () => {
    authApi.getCurrentUser.mockRejectedValue(new Error('Unauthorized'));
    authApi.loginWithPassword.mockRejectedValue(
      new Error('Invalid email address or password')
    );

    renderWithRouter('/login');

    fireEvent.change(screen.getByLabelText(/Email Address/i), {
      target: { value: 'ada@example.edu' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'WrongPass123' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Sign in with Password/i }));

    expect(
      await screen.findByText(/Invalid email address or password/i)
    ).toBeInTheDocument();
  });

  it('4. Account registration uses email + password only and does not offer dashboard passkey enrollment', async () => {
    authApi.getCurrentUser.mockRejectedValue(new Error('Unauthorized'));
    authApi.registerUser.mockResolvedValue({
      authenticated: true,
      userId: '11111111-2222-3333-4444-555555555555',
      email: 'ada@example.edu',
      displayName: 'Ada Lovelace',
      authMethod: 'PASSWORD_REGISTRATION',
      passkeyCount: 0,
    });
    authApi.listCredentials.mockResolvedValue([]);

    renderWithRouter('/register');

    expect(
      screen.queryByText(/Register a passkey after creating your account/i)
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Full Name/i), {
      target: { value: 'Ada Lovelace' },
    });
    fireEvent.change(screen.getByLabelText(/Email Address/i), {
      target: { value: 'ada@example.edu' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'Password123' },
    });
    fireEvent.change(screen.getByLabelText(/^Confirm Password$/i), {
      target: { value: 'Password123' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Create Account/i }));

    expect(
      await screen.findByText(/Welcome back, Ada Lovelace/i, {}, { timeout: 5000 })
    ).toBeInTheDocument();
    expect(navigator.credentials.create).not.toHaveBeenCalled();
    expect(
      screen.queryByRole('button', { name: /Register a New Passkey/i })
    ).not.toBeInTheDocument();
  });

  it('5. Dashboard login uses email + password only, hides passkey sign-in, and redirects to dashboard', async () => {
    authApi.getCurrentUser.mockRejectedValue(new Error('Unauthorized'));
    authApi.listCredentials.mockResolvedValue([]);

    authApi.loginWithPassword.mockResolvedValue({
      authenticated: true,
      userId: '11111111-2222-3333-4444-555555555555',
      email: 'ada@example.edu',
      displayName: 'Ada Lovelace',
      authMethod: 'PASSWORD',
      verificationTimeMs: 42.1,
      passkeyCount: 0,
    });

    renderWithRouter('/login');

    expect(
      screen.queryByRole('button', { name: /Sign in with Passkey/i })
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Email Address/i), {
      target: { value: 'ada@example.edu' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'Password123' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Sign in with Password/i }));

    expect(
      await screen.findByText(/Welcome back, Ada Lovelace/i, {}, { timeout: 5000 })
    ).toBeInTheDocument();
    expect(screen.getByText(/Vault not set up/i)).toBeInTheDocument();
  });

  it('6. Dashboard access control redirects unauthenticated visitors to /login', async () => {
    authApi.getCurrentUser.mockRejectedValue(new Error('Unauthorized'));
    renderWithRouter('/dashboard');

    expect(
      await screen.findByRole('heading', { name: /Welcome Back/i })
    ).toBeInTheDocument();
  });

  it('7. My Passkeys lists vault passkeys from Phase 5 API, supports rename, and asks confirmation before delete', async () => {
    authApi.getCurrentUser.mockResolvedValue({
      authenticated: true,
      userId: '11111111-2222-3333-4444-555555555555',
      email: 'ada@example.edu',
      displayName: 'Ada Lovelace',
      authMethod: 'PASSWORD',
      passkeyCount: 0,
    });

    authApi.getVaultMeta.mockResolvedValue({
      initialized: true,
      kdfIterations: 600000,
      createdAt: '2026-11-25T10:00:00Z',
    });

    authApi.listVaultCredentials
      .mockResolvedValueOnce([
        {
          id: 'vault-cred-999',
          rpId: 'localhost',
          credentialId: 'Y3JlZC1pZC0x',
          displayName: 'dave@demo.local',
          nickname: 'Original Label',
          deviceLabel: 'Chrome Extension',
          signCount: 4,
          createdAt: '2026-11-25T10:00:00Z',
          updatedAt: '2026-11-25T12:00:00Z',
          lastUsedAt: '2026-11-25T12:00:00Z',
        },
      ])
      .mockResolvedValueOnce([
        {
          id: 'vault-cred-999',
          rpId: 'localhost',
          credentialId: 'Y3JlZC1pZC0x',
          displayName: 'dave@demo.local',
          nickname: 'Work Laptop Key',
          deviceLabel: 'Chrome Extension',
          signCount: 4,
          createdAt: '2026-11-25T10:00:00Z',
          updatedAt: '2026-11-25T12:05:00Z',
          lastUsedAt: '2026-11-25T12:00:00Z',
        },
      ])
      .mockResolvedValueOnce([]);

    authApi.updateVaultCredential.mockResolvedValue({
      id: 'vault-cred-999',
      nickname: 'Work Laptop Key',
    });
    authApi.deleteVaultCredential.mockResolvedValue({ deleted: true });

    renderWithRouter('/passkeys');

    expect(await screen.findByRole('heading', { name: 'Original Label' })).toBeInTheDocument();
    expect(screen.getAllByText('localhost').length).toBeGreaterThan(0);
    expect(screen.getAllByText('dave@demo.local').length).toBeGreaterThan(0);

    // Rename passkey
    fireEvent.click(screen.getByRole('button', { name: /^Rename$/i }));
    fireEvent.change(screen.getByLabelText(/Passkey nickname/i), {
      target: { value: 'Work Laptop Key' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Name/i }));

    await waitFor(() => {
      expect(authApi.updateVaultCredential).toHaveBeenCalledWith('vault-cred-999', {
        nickname: 'Work Laptop Key',
      });
    });
    expect(await screen.findByRole('heading', { name: 'Work Laptop Key' })).toBeInTheDocument();

    // Delete with confirmation
    fireEvent.click(screen.getByRole('button', { name: /^Delete$/i }));
    expect(
      screen.getByText(/Delete this passkey from the server\?/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Confirm Delete/i }));

    await waitFor(() => {
      expect(authApi.deleteVaultCredential).toHaveBeenCalledWith('vault-cred-999');
    });
  });

  it('8. Website Vault supports Demo RP (localhost:8081), opens registration tab with guide, and keeps Gmail Integration Not Supported', async () => {
    const openSpy = vi.spyOn(window, 'open').mockImplementation(() => null);
    authApi.getCurrentUser.mockResolvedValue({
      authenticated: true,
      userId: '11111111-2222-3333-4444-555555555555',
      email: 'sahithi@crypto.edu',
      displayName: 'Sahithi Gunturu',
      authMethod: 'PASSWORD',
      passkeyCount: 0,
    });
    authApi.listCredentials.mockResolvedValue([]);
    authApi.listWebsites
      .mockResolvedValueOnce([
        {
          id: 'site-demo',
          websiteName: 'Demo Relying Party',
          websiteUrl: 'http://localhost:8081',
          allowedDomain: 'localhost',
          email: 'alice@demo.local',
          category: 'Work',
          passkeyStatus: 'Not configured',
          credentialStatus: 'Not Registered',
          providerSupportsPasskeys: true,
          securitySettingsUrl: 'http://localhost:8081',
          createdAt: '2026-11-25T10:00:00Z',
          updatedAt: '2026-11-25T10:00:00Z',
        },
        {
          id: 'site-gmail',
          websiteName: 'Gmail',
          websiteUrl: 'https://accounts.google.com',
          allowedDomain: 'google.com',
          email: 'sahithi@gmail.com',
          category: 'Social Media',
          passkeyStatus: 'Not configured',
          credentialStatus: 'Integration Not Supported',
          providerSupportsPasskeys: false,
          securitySettingsUrl: 'https://myaccount.google.com/signinoptions/passkeys',
          createdAt: '2026-11-25T10:00:00Z',
          updatedAt: '2026-11-25T10:00:00Z',
        },
      ])
      .mockResolvedValueOnce([
        {
          id: 'site-demo',
          websiteName: 'Demo Relying Party',
          websiteUrl: 'http://localhost:8081',
          allowedDomain: 'localhost',
          email: 'alice@demo.local',
          category: 'Work',
          passkeyStatus: 'Not configured',
          credentialStatus: 'Registration Pending',
          providerSupportsPasskeys: true,
          securitySettingsUrl: 'http://localhost:8081',
          createdAt: '2026-11-25T10:00:00Z',
          updatedAt: '2026-11-25T10:05:00Z',
        },
      ]);

    authApi.initiateWebsitePasskey = vi.fn().mockResolvedValue({
      id: 'site-demo',
      websiteName: 'Demo Relying Party',
      websiteUrl: 'http://localhost:8081',
      allowedDomain: 'localhost',
      email: 'alice@demo.local',
      credentialStatus: 'Registration Pending',
      securitySettingsUrl: 'http://localhost:8081',
    });

    renderWithRouter('/websites');

    expect(await screen.findByRole('heading', { name: 'Demo Relying Party' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Gmail' })).toBeInTheDocument();
    expect(screen.getAllByText('Integration Not Supported').length).toBeGreaterThan(0);

    const createButtons = screen.getAllByRole('button', { name: /^Create Passkey$/i });
    fireEvent.click(createButtons[0]);

    await waitFor(() => {
      expect(authApi.initiateWebsitePasskey).toHaveBeenCalledWith('site-demo');
      expect(openSpy).toHaveBeenCalledWith('http://localhost:8081', '_blank', 'noopener,noreferrer');
    });
    const guideMatches = await screen.findAllByText(
      /Click the site's own Register passkey button, then approve in AegisKey\./i
    );
    expect(guideMatches.length).toBeGreaterThan(0);

    openSpy.mockRestore();
  });

  it('9. Chrome Extension matcher detects Gmail, Instagram, Facebook, GitHub, handles multiple accounts, and blocks phishing domains', () => {
    const vaultEntries = [
      {
        id: 'g-1',
        websiteName: 'Gmail Personal',
        websiteUrl: 'https://accounts.google.com',
        allowedDomain: 'google.com',
        email: 'sahithi@gmail.com',
        category: 'Social Media',
        credentialStatus: 'Registered',
      },
      {
        id: 'g-2',
        websiteName: 'Gmail University',
        websiteUrl: 'https://mail.google.com',
        allowedDomain: 'google.com',
        email: 'sahithi@university.edu',
        category: 'Education',
        credentialStatus: 'Not Registered',
      },
      {
        id: 'gh-1',
        websiteName: 'GitHub',
        websiteUrl: 'https://github.com',
        allowedDomain: 'github.com',
        email: 'sahithi@crypto.edu',
        category: 'Work',
        credentialStatus: 'Authentication Available',
      },
      {
        id: 'ig-1',
        websiteName: 'Instagram',
        websiteUrl: 'https://www.instagram.com/accounts/login/',
        allowedDomain: 'instagram.com',
        email: 'sahithi_ig',
        category: 'Social Media',
        credentialStatus: 'Registration Pending',
      },
    ];

    // 1. accounts.google.com matches both Google accounts
    const googleMatches = findMatchingWebsites('accounts.google.com', vaultEntries);
    expect(googleMatches).toHaveLength(2);
    expect(googleMatches[0].credentialStatus).toBe('Registered');
    expect(googleMatches[0].securitySettingsUrl).toBe(
      'https://myaccount.google.com/signinoptions/passkeys'
    );

    // 2. Phishing lookalike domains MUST NOT match google.com or instagram.com
    expect(findMatchingWebsites('evil-google.com', vaultEntries)).toHaveLength(0);
    expect(findMatchingWebsites('google.com.attacker.com', vaultEntries)).toHaveLength(0);
    expect(findMatchingWebsites('evil-instagram.com', vaultEntries)).toHaveLength(0);
    expect(isHostnameMatch('fakegithub.com', vaultEntries[2])).toBe(false);

    // 3. Instagram Accounts Center matches Instagram entry
    const igMatches = findMatchingWebsites('accountscenter.instagram.com', vaultEntries);
    expect(igMatches).toHaveLength(1);
    expect(igMatches[0].credentialStatus).toBe('Registration Pending');
    expect(igMatches[0].securitySettingsUrl).toBe(
      'https://accountscenter.instagram.com/password_and_security/passkeys'
    );

    // 4. github.com matches GitHub entry and resolves official passkey settings link
    const githubMatches = findMatchingWebsites('github.com', vaultEntries);
    expect(githubMatches).toHaveLength(1);
    expect(githubMatches[0].email).toBe('sahithi@crypto.edu');
    expect(resolveOfficialPasskeyUrl('GitHub', 'https://github.com', 'github.com')).toBe(
      'https://github.com/settings/passkeys'
    );

    // 5. URL validation rejects javascript: URIs and accepts https:
    expect(isValidExternalUrl('javascript:alert(1)')).toBe(false);
    expect(isValidExternalUrl('https://github.com/settings/passkeys')).toBe(true);
  });
});
