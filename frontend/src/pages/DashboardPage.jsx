import React, { useEffect, useState, useCallback } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { authApi } from '../services/api';
import NotificationBanner from '../components/NotificationBanner';
import WebsiteVaultSection from '../components/WebsiteVaultSection';
import SecurityActivitySection from '../components/SecurityActivitySection';
import {
  AegisLogoIcon,
  ShieldLockIllustration,
  WebsiteBrandLogo,
  HomeIcon,
  KeyIcon,
  GlobeLockIcon,
  ActivityIcon,
  UserIcon,
  LogoutIcon,
  FingerprintIcon,
  ShieldCheckIcon,
  AlertCircleIcon,
  SearchIcon,
  BellIcon,
  CheckIcon,
  PlusCircleIcon,
  EditPencilIcon,
} from '../components/Icons';

function formatTwoDigits(value) {
  const num = Number(value) || 0;
  return String(num).padStart(2, '0');
}

function formatRelativeTime(isoString) {
  if (!isoString) return 'Just now';
  const date = new Date(isoString);
  const diffSeconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSeconds < 60) return 'Just now';
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes} min${diffMinutes === 1 ? '' : 's'} ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours} hour${diffHours === 1 ? '' : 's'} ago`;
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays} day${diffDays === 1 ? '' : 's'} ago`;
}

function mapActivityVisual(eventType) {
  switch (eventType) {
    case 'VAULT_PASSKEY_CREATED':
      return {
        title: 'Passkey created',
        circleClass: 'tl-icon-green',
        Icon: CheckIcon,
      };
    case 'VAULT_PASSKEY_USED':
      return {
        title: 'Passkey used',
        circleClass: 'tl-icon-green',
        Icon: CheckIcon,
      };
    case 'VAULT_PASSKEY_DELETED':
      return {
        title: 'Passkey deleted',
        circleClass: 'tl-icon-orange',
        Icon: EditPencilIcon,
      };
    case 'VAULT_UNLOCKED':
      return {
        title: 'Vault unlocked',
        circleClass: 'tl-icon-blue',
        Icon: CheckIcon,
      };
    case 'DOMAIN_MISMATCH_BLOCKED':
      return {
        title: 'Blocked domain mismatch',
        circleClass: 'tl-icon-orange',
        Icon: AlertCircleIcon,
      };
    case 'LOGIN_SUCCESS':
      return {
        title: 'Dashboard sign-in',
        circleClass: 'tl-icon-green',
        Icon: CheckIcon,
      };
    case 'VAULT_ENTRY_ADDED':
      return {
        title: 'Website added',
        circleClass: 'tl-icon-blue',
        Icon: PlusCircleIcon,
      };
    case 'VAULT_ENTRY_UPDATED':
      return {
        title: 'Website updated',
        circleClass: 'tl-icon-orange',
        Icon: EditPencilIcon,
      };
    case 'VAULT_ENTRY_DELETED':
      return {
        title: 'Website removed',
        circleClass: 'tl-icon-orange',
        Icon: EditPencilIcon,
      };
    case 'WEBSITE_PASSKEY_INITIATED':
      return {
        title: 'Website passkey pending',
        circleClass: 'tl-icon-blue',
        Icon: PlusCircleIcon,
      };
    case 'WEBSITE_PASSKEY_REGISTERED':
      return {
        title: 'Website passkey registered',
        circleClass: 'tl-icon-green',
        Icon: CheckIcon,
      };
    case 'WEBSITE_PASSKEY_AUTHENTICATED':
      return {
        title: 'Website passkey used',
        circleClass: 'tl-icon-green',
        Icon: CheckIcon,
      };
    case 'WEBSITE_PASSKEY_FAILED':
    case 'WEBSITE_PASSKEY_UNSUPPORTED':
      return {
        title: 'Website passkey notice',
        circleClass: 'tl-icon-orange',
        Icon: AlertCircleIcon,
      };
    case 'LOGIN_FAILED':
      return {
        title: 'Failed login attempt',
        circleClass: 'tl-icon-orange',
        Icon: AlertCircleIcon,
      };
    case 'USER_REGISTERED':
    default:
      return {
        title: 'Account activity',
        circleClass: 'tl-icon-blue',
        Icon: CheckIcon,
      };
  }
}

function getMiniVaultStatusClass(status) {
  const lower = (status || '').toLowerCase();
  if (
    lower === 'registered' ||
    lower === 'authentication available' ||
    (lower.includes('enabled') && !lower.includes('not enabled') && !lower.includes('disabled'))
  ) {
    return 'mini-status-enabled';
  }
  if (lower.includes('pending') || lower.includes('not sure') || lower.includes('unavailable')) {
    return 'mini-status-unsure';
  }
  return 'mini-status-disabled';
}

export default function DashboardPage({ initialSection = 'overview' }) {
  const { user, logout, showNotification } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const resolveTabFromPath = (pathname, fallback) => {
    if (pathname === '/passkeys') return 'passkeys';
    if (pathname === '/websites') return 'websites';
    if (pathname === '/security-activity') return 'activity';
    if (pathname === '/profile') return 'profile';
    return fallback;
  };

  const [activeTab, setActiveTab] = useState(() =>
    resolveTabFromPath(location.pathname, initialSection)
  );
  const [searchQuery, setSearchQuery] = useState('');
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);

  const [vaultCredentials, setVaultCredentials] = useState([]);
  const [vaultMeta, setVaultMeta] = useState(null);
  const [websites, setWebsites] = useState([]);
  const [activities, setActivities] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loadingData, setLoadingData] = useState(true);
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [renamingId, setRenamingId] = useState(null);
  const [renameInput, setRenameInput] = useState('');
  const [savingRenameId, setSavingRenameId] = useState(null);

  useEffect(() => {
    setActiveTab(resolveTabFromPath(location.pathname, initialSection));
  }, [location.pathname, initialSection]);

  const loadDashboardData = useCallback(async () => {
    setLoadingData(true);
    try {
      const [vaultCredList, metaData, websiteList, summaryData, activityList] = await Promise.all([
        authApi.listVaultCredentials
          ? authApi.listVaultCredentials().catch(() => [])
          : Promise.resolve([]),
        authApi.getVaultMeta ? authApi.getVaultMeta().catch(() => null) : Promise.resolve(null),
        authApi.listWebsites ? authApi.listWebsites().catch(() => []) : Promise.resolve([]),
        authApi.getDashboardSummary
          ? authApi.getDashboardSummary().catch(() => null)
          : Promise.resolve(null),
        authApi.getSecurityActivity
          ? authApi.getSecurityActivity().catch(() => [])
          : Promise.resolve([]),
      ]);
      setVaultCredentials(Array.isArray(vaultCredList) ? vaultCredList : []);
      setVaultMeta(metaData || null);
      setWebsites(Array.isArray(websiteList) ? websiteList : []);
      setSummary(summaryData || null);
      setActivities(Array.isArray(activityList) ? activityList : []);
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    loadDashboardData();
  }, [loadDashboardData]);

  const navigateToSection = (section, routePath) => {
    setActiveTab(section);
    setProfileMenuOpen(false);
    if (routePath && location.pathname !== routePath) {
      navigate(routePath);
    }
  };

  const handleLogout = async () => {
    setProfileMenuOpen(false);
    try {
      await logout();
      showNotification('success', 'Logged out securely.');
      navigate('/login');
    } catch (err) {
      showNotification('error', err.message || 'Logout failed.');
    }
  };

  const handleStartRenameVaultCredential = (cred) => {
    setRenamingId(cred.id);
    setRenameInput(cred.nickname || cred.displayName || '');
    setConfirmDeleteId(null);
  };

  const handleSaveRenameVaultCredential = async (id) => {
    const trimmed = renameInput.trim();
    if (!trimmed) {
      showNotification('error', 'Nickname cannot be empty.');
      return;
    }
    setSavingRenameId(id);
    try {
      await authApi.updateVaultCredential(id, { nickname: trimmed });
      setRenamingId(null);
      setRenameInput('');
      showNotification('success', `Renamed passkey to "${trimmed}".`);
      await loadDashboardData();
    } catch (err) {
      showNotification('error', err.message || 'Failed to rename passkey.');
    } finally {
      setSavingRenameId(null);
    }
  };

  const handleConfirmDeleteVaultCredential = async (id) => {
    setDeletingId(id);
    try {
      await authApi.deleteVaultCredential(id);
      setConfirmDeleteId(null);
      showNotification(
        'success',
        'Passkey deleted from the server. The extension will remove it on its next sync.'
      );
      await loadDashboardData();
    } catch (err) {
      showNotification('error', err.message || 'Failed to delete passkey.');
    } finally {
      setDeletingId(null);
    }
  };

  if (!user) {
    return null;
  }

  const firstName = (user.displayName || user.email || 'User').split(' ')[0];

  const totalPasskeysRegistered = vaultCredentials.length;
  const totalWebsitesSaved = summary?.totalWebsitesSaved ?? websites.length;
  const websitesPasskeyEnabled =
    summary?.websitesPasskeyEnabled ??
    websites.filter(
      (w) =>
        w.credentialStatus === 'Registered' ||
        w.credentialStatus === 'Authentication Available'
    ).length;
  const websitesNeedingSetup =
    summary?.websitesNeedingPasskeySetup ??
    Math.max(0, totalWebsitesSaved - websitesPasskeyEnabled);

  const isVaultSetUp = Boolean(vaultMeta && vaultMeta.initialized);
  const lastVaultSyncIso = vaultCredentials.reduce((latest, cred) => {
    const candidate = cred.updatedAt || cred.createdAt;
    if (!candidate) return latest;
    if (!latest) return candidate;
    return Date.parse(candidate) > Date.parse(latest) ? candidate : latest;
  }, vaultMeta?.createdAt || null);

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredVaultCredentials = normalizedQuery
    ? vaultCredentials.filter(
        (c) =>
          (c.rpId || '').toLowerCase().includes(normalizedQuery) ||
          (c.displayName || '').toLowerCase().includes(normalizedQuery) ||
          (c.nickname || '').toLowerCase().includes(normalizedQuery) ||
          (c.deviceLabel || '').toLowerCase().includes(normalizedQuery)
      )
    : vaultCredentials;
  const filteredWebsites = normalizedQuery
    ? websites.filter(
        (w) =>
          (w.websiteName || '').toLowerCase().includes(normalizedQuery) ||
          (w.email || '').toLowerCase().includes(normalizedQuery) ||
          (w.category || '').toLowerCase().includes(normalizedQuery)
      )
    : websites;

  const filteredActivities = normalizedQuery
    ? activities.filter(
        (a) =>
          (a.description || '').toLowerCase().includes(normalizedQuery) ||
          (a.eventType || '').toLowerCase().includes(normalizedQuery)
      )
    : activities;

  return (
    <div className="ref-dashboard-layout">
      {/* ====================================================================
          LEFT DARK NAVY SIDEBAR
         ==================================================================== */}
      <aside className="ref-sidebar" aria-label="Dashboard Navigation">
        <div className="ref-sidebar-top">
          <div className="ref-brand-header">
            <div className="ref-brand-logo-row">
              <AegisLogoIcon size={30} />
              <span className="ref-brand-title">AegisKey</span>
            </div>
            <p className="ref-brand-tagline">
              Your Identity. Your Device.
              <br />
              Your Security.
            </p>
          </div>

          <nav className="ref-sidebar-nav">
            <button
              type="button"
              className={`ref-nav-item ${activeTab === 'overview' ? 'active' : ''}`}
              onClick={() => navigateToSection('overview', '/dashboard')}
            >
              <HomeIcon size={19} />
              <span>Overview</span>
            </button>

            <button
              type="button"
              className={`ref-nav-item ${activeTab === 'passkeys' ? 'active' : ''}`}
              onClick={() => navigateToSection('passkeys', '/passkeys')}
            >
              <KeyIcon size={19} />
              <span>My Passkeys</span>
            </button>

            <button
              type="button"
              className={`ref-nav-item ${activeTab === 'websites' ? 'active' : ''}`}
              onClick={() => navigateToSection('websites', '/websites')}
            >
              <GlobeLockIcon size={19} />
              <span>Website Vault</span>
            </button>

            <button
              type="button"
              className={`ref-nav-item ${activeTab === 'activity' ? 'active' : ''}`}
              onClick={() => navigateToSection('activity', '/security-activity')}
            >
              <ActivityIcon size={19} />
              <span>Security Activity</span>
            </button>

            <button
              type="button"
              className={`ref-nav-item ${activeTab === 'profile' ? 'active' : ''}`}
              onClick={() => navigateToSection('profile', '/profile')}
            >
              <UserIcon size={19} />
              <span>Profile</span>
            </button>

            <div className="ref-sidebar-divider" />

            <button
              type="button"
              className="ref-nav-item ref-nav-logout"
              onClick={handleLogout}
            >
              <LogoutIcon size={19} />
              <span>Logout</span>
            </button>
          </nav>
        </div>

        {/* Bottom 3D Shield Emblem */}
        <div className="ref-sidebar-artwork" aria-hidden="true">
          <ShieldLockIllustration size={135} variant="dark" />
        </div>
      </aside>

      {/* ====================================================================
          RIGHT WORKSPACE AREA
         ==================================================================== */}
      <div className="ref-workspace">
        {/* TOP NAVIGATION BAR */}
        <header className="ref-topbar">
          <div className="ref-search-box">
            <SearchIcon size={17} className="ref-search-icon" />
            <input
              type="search"
              placeholder="Search anything..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search dashboard"
            />
          </div>

          <div className="ref-topbar-right">
            <button
              type="button"
              className="ref-notification-btn"
              onClick={() => navigateToSection('activity', '/security-activity')}
              aria-label="View security notifications"
              title="Security Activity"
            >
              <BellIcon size={20} />
              {activities.length > 0 && (
                <span className="ref-notification-badge">
                  {Math.min(9, activities.length)}
                </span>
              )}
            </button>

            <div className="ref-profile-dropdown-wrap">
              <button
                type="button"
                className="ref-profile-trigger"
                onClick={() => setProfileMenuOpen((prev) => !prev)}
                aria-expanded={profileMenuOpen}
              >
                <span className="ref-profile-avatar">
                  {(user.displayName || user.email || 'S').charAt(0).toUpperCase()}
                </span>
                <span className="ref-profile-name">{firstName}</span>
                <span className="ref-profile-caret" aria-hidden="true">
                  ▾
                </span>
              </button>

              {profileMenuOpen && (
                <div className="ref-profile-menu" role="menu">
                  <div className="ref-profile-menu-header">
                    <strong>{user.displayName}</strong>
                    <span>{user.email}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => navigateToSection('profile', '/profile')}
                  >
                    Profile Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => navigateToSection('passkeys', '/passkeys')}
                  >
                    My Passkeys ({totalPasskeysRegistered})
                  </button>
                  <button
                    type="button"
                    onClick={() => navigateToSection('websites', '/websites')}
                  >
                    Website Vault ({totalWebsitesSaved})
                  </button>
                  <button
                    type="button"
                    className="ref-menu-logout"
                    onClick={handleLogout}
                  >
                    Logout
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <div className="ref-workspace-content">
          <NotificationBanner />

          {/* WELCOME HERO BANNER */}
          <section className="ref-welcome-banner">
            <div className="ref-welcome-copy">
              <div className="ref-welcome-title-row">
                <h1 className="ref-welcome-heading">
                  Welcome back, {user.displayName}! <span aria-hidden="true">👋</span>
                </h1>
              </div>
              <p className="ref-welcome-subtitle">Your digital security at a glance.</p>
            </div>

            <div className="ref-welcome-illustration" aria-hidden="true">
              <ShieldLockIllustration size={126} variant="light" />
            </div>
          </section>

          {/* ================================================================
              OVERVIEW TAB (Matches Reference Screenshot Layout)
             ================================================================ */}
          {activeTab === 'overview' && (
            <>
              {/* 4 HORIZONTAL METRIC CARDS */}
              <section className="ref-stats-grid" aria-label="Security Statistics">
                <div className="ref-stat-card">
                  <div className="ref-stat-icon ref-stat-icon-blue">
                    <KeyIcon size={24} />
                  </div>
                  <div className="ref-stat-body">
                    <strong className="ref-stat-number">
                      {formatTwoDigits(totalPasskeysRegistered)}
                    </strong>
                    <span className="ref-stat-label">Vault passkeys</span>
                  </div>
                  <span className="ref-stat-delta">&uarr; +{totalPasskeysRegistered}</span>
                </div>

                <div className="ref-stat-card">
                  <div className="ref-stat-icon ref-stat-icon-indigo">
                    <GlobeLockIcon size={24} />
                  </div>
                  <div className="ref-stat-body">
                    <strong className="ref-stat-number">
                      {formatTwoDigits(totalWebsitesSaved)}
                    </strong>
                    <span className="ref-stat-label">Saved websites</span>
                  </div>
                  <span className="ref-stat-delta">&uarr; +{totalWebsitesSaved}</span>
                </div>

                <div className="ref-stat-card">
                  <div className="ref-stat-icon ref-stat-icon-green">
                    <ShieldCheckIcon size={24} />
                  </div>
                  <div className="ref-stat-body">
                    <strong className="ref-stat-number">
                      {formatTwoDigits(websitesPasskeyEnabled)}
                    </strong>
                    <span className="ref-stat-label">Passkey enabled websites</span>
                  </div>
                  <span className="ref-stat-delta">&uarr; +{websitesPasskeyEnabled}</span>
                </div>

                <div className="ref-stat-card">
                  <div className="ref-stat-icon ref-stat-icon-orange">
                    <AlertCircleIcon size={24} />
                  </div>
                  <div className="ref-stat-body">
                    <strong className="ref-stat-number">
                      {formatTwoDigits(websitesNeedingSetup)}
                    </strong>
                    <span className="ref-stat-label">Need passkey setup</span>
                  </div>
                  <span className="ref-stat-delta">&uarr; +{websitesNeedingSetup}</span>
                </div>
              </section>

              {/* MIDDLE ROW: QUICK ACTIONS + WEBSITE VAULT MINI-CARDS */}
              <div className="ref-middle-row">
                {/* Quick Actions Card */}
                <section className="ref-card ref-quick-actions-card" aria-label="Quick Actions">
                  <h2 className="ref-card-title">Quick Actions</h2>

                  <div className="ref-quick-btns">
                    <button
                      type="button"
                      className="ref-qa-btn ref-qa-btn-primary"
                      onClick={() => navigateToSection('websites', '/websites')}
                    >
                      <span className="ref-qa-btn-left">
                        <GlobeLockIcon size={20} />
                        <span>Add a Website</span>
                      </span>
                      <span aria-hidden="true">&rarr;</span>
                    </button>

                    <button
                      type="button"
                      className="ref-qa-btn ref-qa-btn-secondary"
                      onClick={() => navigateToSection('passkeys', '/passkeys')}
                    >
                      <span className="ref-qa-btn-left">
                        <FingerprintIcon size={20} />
                        <span>View Managed Passkeys</span>
                      </span>
                      <span aria-hidden="true">&rarr;</span>
                    </button>
                  </div>
                </section>

                {/* Website Vault Preview Card */}
                <section className="ref-card ref-vault-preview-card" aria-label="Website Vault Overview">
                  <div className="ref-card-header-row">
                    <div className="ref-card-heading-with-icon">
                      <span className="ref-heading-icon-blue">
                        <GlobeLockIcon size={20} />
                      </span>
                      <h2 className="ref-card-title">Website Vault</h2>
                    </div>

                    <button
                      type="button"
                      className="ref-view-all-link"
                      onClick={() => navigateToSection('websites', '/websites')}
                    >
                      View All &rarr;
                    </button>
                  </div>

                  {loadingData ? (
                    <p className="muted-copy">Loading saved websites...</p>
                  ) : filteredWebsites.length === 0 ? (
                    <div className="empty-state-box">
                      <p>
                        No websites in your vault yet. Click <strong>Add a Website</strong> to add
                        Google, GitHub, Microsoft, or your College Portal.
                      </p>
                    </div>
                  ) : (
                    <div className="ref-vault-mini-grid">
                      {filteredWebsites.slice(0, 4).map((site) => (
                        <article
                          key={site.id}
                          className="ref-vault-mini-card"
                          onClick={() => navigateToSection('websites', '/websites')}
                          role="button"
                          tabIndex={0}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') navigateToSection('websites', '/websites');
                          }}
                        >
                          <div className="ref-mini-logo-wrap">
                            <WebsiteBrandLogo name={site.websiteName} size={38} />
                          </div>
                          <h3 className="ref-mini-site-name">{site.websiteName}</h3>
                          <span className="ref-mini-site-email" title={site.email}>
                            {site.email}
                          </span>
                          <span
                            className={`ref-mini-status-pill ${getMiniVaultStatusClass(
                              site.credentialStatus || site.passkeyStatus
                            )}`}
                          >
                            {site.credentialStatus || site.passkeyStatus}
                          </span>
                        </article>
                      ))}
                    </div>
                  )}
                </section>
              </div>

              {/* BOTTOM ROW: RECENT SECURITY ACTIVITY + ACCOUNT SECURITY STATUS CARD */}
              <div className="ref-bottom-row">
                {/* Recent Security Activity Card */}
                <section
                  className="ref-card ref-activity-preview-card"
                  aria-label="Recent Security Activity"
                >
                  <div className="ref-card-header-row">
                    <div className="ref-card-heading-with-icon">
                      <span className="ref-heading-icon-blue">
                        <ActivityIcon size={20} />
                      </span>
                      <h2 className="ref-card-title">Recent Security Activity</h2>
                    </div>

                    <button
                      type="button"
                      className="ref-view-all-link"
                      onClick={() => navigateToSection('activity', '/security-activity')}
                    >
                      View All &rarr;
                    </button>
                  </div>

                  {loadingData ? (
                    <p className="muted-copy">Loading recent activity...</p>
                  ) : filteredActivities.length === 0 ? (
                    <div className="empty-state-box">
                      <p>No security events recorded yet.</p>
                    </div>
                  ) : (
                    <ul className="ref-timeline-list">
                      {filteredActivities.slice(0, 4).map((act) => {
                        const visual = mapActivityVisual(act.eventType);
                        const EventIcon = visual.Icon;
                        return (
                          <li key={act.id} className="ref-timeline-item">
                            <div className={`ref-tl-dot ${visual.circleClass}`}>
                              <EventIcon size={13} />
                            </div>
                            <div className="ref-tl-content">
                              <strong>{visual.title}</strong>
                              <span>{act.description}</span>
                            </div>
                            <time className="ref-tl-time">
                              {formatRelativeTime(act.createdAt)}
                            </time>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </section>

                {/* Encrypted Vault Status Card (Never claims to read extension lock state) */}
                <aside
                  className="ref-security-cta-card"
                  aria-label="Encrypted Vault Status"
                >
                  <div className="ref-security-shield-badge">
                    <ShieldCheckIcon size={30} />
                  </div>
                  <h3>{isVaultSetUp ? 'Vault set up' : 'Vault not set up'}</h3>
                  <p>
                    {isVaultSetUp
                      ? lastVaultSyncIso
                        ? `Last synced: ${new Date(lastVaultSyncIso).toLocaleString()}`
                        : 'Your encrypted vault is ready to use.'
                      : 'Open the AegisKey Chrome Extension to set your master password.'}
                  </p>
                  <button
                    type="button"
                    className="ref-security-details-btn"
                    onClick={() => navigateToSection('passkeys', '/passkeys')}
                  >
                    Manage Passkeys &rarr;
                  </button>
                </aside>
              </div>
            </>
          )}

          {/* ================================================================
              MY PASSKEYS TAB (Zero-Knowledge Vault Passkeys from /api/vault/credentials)
             ================================================================ */}
          {activeTab === 'passkeys' && (
            <>
              <section className="surface-panel mt-sm" aria-label="Managed Website Passkeys">
                <div className="panel-header">
                  <div>
                    <span className="eyebrow-tag">Saved Passkeys</span>
                    <h2 className="panel-title">
                      My Passkeys ({filteredVaultCredentials.length})
                    </h2>
                    <p className="panel-subtitle">
                      Your website passkeys are protected with end-to-end encryption. Only you can
                      unlock them with your master password.
                    </p>
                  </div>
                </div>

                {loadingData ? (
                  <p className="muted-copy">Loading vault passkeys...</p>
                ) : filteredVaultCredentials.length === 0 ? (
                  <div className="empty-state-box">
                    <p>
                      No passkeys are stored in your vault yet. Visit a supported website with the
                      AegisKey Chrome Extension active to create your first passkey.
                    </p>
                  </div>
                ) : (
                  <div className="credential-cards-list">
                    {filteredVaultCredentials.map((cred) => {
                      const isConfirming = confirmDeleteId === cred.id;
                      const isRenaming = renamingId === cred.id;
                      return (
                        <article key={cred.id} className="credential-detail-card">
                          <div className="credential-main-info">
                            <div className="credential-title-row">
                              <span className="icon-feature-badge icon-badge-indigo">
                                <FingerprintIcon size={18} />
                              </span>
                              <div>
                                <h3>{cred.nickname || cred.displayName}</h3>
                                <span className="cred-item-sub">
                                  Site: <code>{cred.rpId}</code> &middot; Account:{' '}
                                  <code>{cred.displayName}</code>
                                </span>
                              </div>
                              <span className="crypto-badge">Protected</span>
                            </div>

                            {isRenaming && (
                              <div
                                className="vault-form-btn-group"
                                style={{ marginTop: '10px', marginBottom: '10px' }}
                              >
                                <input
                                  type="text"
                                  className="field-input"
                                  value={renameInput}
                                  onChange={(e) => setRenameInput(e.target.value)}
                                  placeholder="Enter nickname"
                                  aria-label="Passkey nickname"
                                  maxLength={150}
                                  disabled={savingRenameId === cred.id}
                                  style={{ maxWidth: '280px' }}
                                />
                                <button
                                  type="button"
                                  className="btn btn-primary btn-sm"
                                  onClick={() => handleSaveRenameVaultCredential(cred.id)}
                                  disabled={savingRenameId === cred.id}
                                >
                                  {savingRenameId === cred.id ? 'Saving...' : 'Save Name'}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => {
                                    setRenamingId(null);
                                    setRenameInput('');
                                  }}
                                  disabled={savingRenameId === cred.id}
                                >
                                  Cancel
                                </button>
                              </div>
                            )}

                            <div className="credential-meta-grid">
                              <div>
                                <span className="meta-caption">Website</span>
                                <code>{cred.rpId}</code>
                              </div>
                              <div>
                                <span className="meta-caption">Account</span>
                                <span>{cred.displayName}</span>
                              </div>
                              <div>
                                <span className="meta-caption">Nickname</span>
                                <span>{cred.nickname || '—'}</span>
                              </div>
                              <div>
                                <span className="meta-caption">Device</span>
                                <span>{cred.deviceLabel || 'Chrome Extension'}</span>
                              </div>
                              <div>
                                <span className="meta-caption">Created</span>
                                <span>
                                  {cred.createdAt
                                    ? new Date(cred.createdAt).toLocaleString()
                                    : '—'}
                                </span>
                              </div>
                              <div>
                                <span className="meta-caption">Last Used</span>
                                <span>
                                  {cred.lastUsedAt
                                    ? new Date(cred.lastUsedAt).toLocaleString()
                                    : 'Never used'}
                                </span>
                              </div>
                              <div>
                                <span className="meta-caption">Times Used</span>
                                <code>{cred.signCount ?? 0}</code>
                              </div>
                            </div>
                          </div>

                          <div className="credential-card-actions">
                            {isConfirming ? (
                              <div
                                className="confirm-delete-cluster"
                                role="group"
                                aria-label="Confirm Deletion"
                              >
                                <span className="confirm-warning-text">
                                  Delete this passkey from the server? The extension will drop it
                                  on next sync.
                                </span>
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  onClick={() => handleConfirmDeleteVaultCredential(cred.id)}
                                  disabled={deletingId === cred.id}
                                >
                                  {deletingId === cred.id ? 'Deleting...' : 'Confirm Delete'}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => setConfirmDeleteId(null)}
                                  disabled={deletingId === cred.id}
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <div className="vault-form-btn-group">
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-sm"
                                  onClick={() => handleStartRenameVaultCredential(cred)}
                                >
                                  Rename
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-danger-outline btn-sm"
                                  onClick={() => {
                                    setConfirmDeleteId(cred.id);
                                    setRenamingId(null);
                                  }}
                                >
                                  Delete
                                </button>
                              </div>
                            )}
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>
            </>
          )}

          {/* ================================================================
              WEBSITE VAULT TAB
             ================================================================ */}
          {activeTab === 'websites' && (
            <WebsiteVaultSection
              websites={filteredWebsites}
              loading={loadingData}
              onChanged={loadDashboardData}
            />
          )}

          {/* ================================================================
              SECURITY ACTIVITY TAB
             ================================================================ */}
          {activeTab === 'activity' && (
            <SecurityActivitySection
              activities={filteredActivities}
              loading={loadingData}
            />
          )}

          {/* ================================================================
              PROFILE TAB
             ================================================================ */}
          {activeTab === 'profile' && (
            <section className="surface-panel" aria-label="User Profile">
              <div className="panel-header">
                <div>
                  <span className="eyebrow-tag">Account Profile</span>
                  <h2 className="panel-title">Identity &amp; Security Summary</h2>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="btn btn-secondary btn-sm"
                >
                  <LogoutIcon size={16} />
                  <span>Logout</span>
                </button>
              </div>

              <dl className="meta-list">
                <div className="meta-row">
                  <dt>Full Name</dt>
                  <dd>
                    <strong>{user.displayName}</strong>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Email Address</dt>
                  <dd>
                    <code>{user.email}</code>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Sign-In Method</dt>
                  <dd>
                    <strong>Email &amp; Password</strong>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Vault Status</dt>
                  <dd>
                    <strong>{isVaultSetUp ? 'Vault set up' : 'Vault not set up'}</strong>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Passkeys Stored in Vault</dt>
                  <dd>
                    <strong>{totalPasskeysRegistered}</strong>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Saved Websites in Vault</dt>
                  <dd>
                    <strong>{totalWebsitesSaved}</strong>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Domain</dt>
                  <dd>
                    <code>{window.location.hostname || 'localhost'}</code>
                  </dd>
                </div>
                {user.accountCreatedAt && (
                  <div className="meta-row">
                    <dt>Account Created</dt>
                    <dd>{new Date(user.accountCreatedAt).toLocaleDateString()}</dd>
                  </div>
                )}
              </dl>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
